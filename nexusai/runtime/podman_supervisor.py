"""Rootless Podman supervisor for strictly network-disabled tool workers.

This v1 supervisor deliberately supports local/offline jobs only. It rejects
all requested network egress because it does not install an independently
verified host firewall allowlist. It requires a rootless Podman installation,
digest-pinned preloaded images, an administrator-controlled mount resolver,
and a deployment-managed 32-byte signing key.
"""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import selectors
import shutil
import signal
import sqlite3
import subprocess
import tarfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from threading import RLock
from typing import Callable, Mapping

from nexusai.adapters.executable import EXECUTABLE_ADAPTERS
from nexusai.core.encrypted_sqlite import (
    DatabaseKeyProvider, backup_encrypted_database, connect_database,
)
from nexusai.core.sqlite_security import backup_sqlite_connection, prepare_private_sqlite_path
from nexusai.evidence.encrypted_file_store import EncryptedFileBlobStore
from nexusai.runtime.contracts import (
    HostResourceCeiling,
    IsolationAttestation,
    WorkerLaunchSpec,
    WorkerRecoverySnapshot,
    WorkerResult,
    WorkerTerminationUnconfirmed,
)

class PodmanSupervisorError(RuntimeError):
    """Raised when Podman cannot prove a required isolation/lifecycle control."""

class PodmanWorkerSupervisor:
    """Create dormant, rootless, network-disabled Podman workers.

    The class never enables network access. A future egress-enabled backend
    must add a separately verified host firewall and DNS/IP pinning layer.
    """

    def __init__(
        self,
        state_path: str | Path,
        *,
        supervisor_id: str,
        signing_key: bytes | None = None,
        output_key: bytes | None = None,
        database_key: bytes | None = None,
        key_provider: DatabaseKeyProvider | None = None,
        signing_key_id: str | None = None,
        output_key_id: str | None = None,
        database_key_id: str | None = None,
        mount_resolver: Callable[[str], str | Path] | None = None,
        podman_binary: str = "podman",
        command_timeout: int = 15,
        output_directory: str | Path | None = None,
        host_ceiling: HostResourceCeiling | None = None,
        popen_factory: Callable[..., subprocess.Popen] = subprocess.Popen,
        run_factory: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    ) -> None:
        if os.name != "posix":
            raise PodmanSupervisorError("The rootless Podman supervisor requires a POSIX host.")
        if not isinstance(supervisor_id, str) or not supervisor_id.strip() or len(supervisor_id) > 256:
            raise ValueError("supervisor_id must be a bounded non-empty string.")
        if key_provider is None:
            if any(value is not None for value in (signing_key_id, output_key_id, database_key_id)):
                raise ValueError("Key IDs require a configured key_provider.")
            if not isinstance(signing_key, bytes) or len(signing_key) != 32:
                raise ValueError("signing_key must contain exactly 32 bytes.")
            if not isinstance(output_key, bytes) or len(output_key) != 32:
                raise ValueError("output_key must contain exactly 32 bytes.")
        else:
            if not callable(getattr(key_provider, "get_key", None)):
                raise TypeError("key_provider must implement get_key(key_id).")
            if any(value is not None for value in (signing_key, output_key, database_key)):
                raise ValueError("Use either raw key bytes or key_provider, not both.")
            key_ids = (signing_key_id, output_key_id, database_key_id)
            if any(not isinstance(value, str) or not value.strip() or len(value) > 128 for value in key_ids):
                raise ValueError("Signing, output and database key IDs are all required with key_provider.")
            if len(set(key_ids)) != 3:
                raise ValueError("Signing, output and database key IDs must be distinct.")
            try:
                signing_key, output_key, database_key = (
                    key_provider.get_key(value) for value in key_ids
                )
            except Exception:
                raise PodmanSupervisorError("Deployment key provider could not resolve worker keys.") from None
            if any(not isinstance(value, bytes) or len(value) != 32 for value in (
                signing_key, output_key, database_key,
            )):
                raise PodmanSupervisorError("Deployment key provider returned invalid worker key material.")
            if len({signing_key, output_key, database_key}) != 3:
                raise PodmanSupervisorError("Worker signing, output and database keys must be independent.")
        if len({signing_key, output_key, *([database_key] if database_key is not None else [])}) != (3 if database_key is not None else 2):
            raise ValueError("Worker signing, output and database keys must be independent.")
        if run_factory is subprocess.run and popen_factory is subprocess.Popen and database_key is None:
            raise PodmanSupervisorError(
                "Production worker metadata requires a SQLCipher key from the deployment vault."
            )
        if not isinstance(podman_binary, str) or not podman_binary:
            raise ValueError("podman_binary is required.")
        if type(command_timeout) is not int or not 1 <= command_timeout <= 120:
            raise ValueError("command_timeout must be between 1 and 120 seconds.")
        self.supervisor_id = supervisor_id
        self._key = signing_key
        self._mount_resolver = mount_resolver
        candidate = shutil.which(podman_binary) if os.path.sep not in podman_binary else podman_binary
        if not candidate:
            raise PodmanSupervisorError("Podman executable was not found.")
        if run_factory is subprocess.run and popen_factory is subprocess.Popen:
            executable_path = Path(candidate)
            if not executable_path.is_absolute():
                raise PodmanSupervisorError("Production Podman executable path must be absolute.")
            try:
                executable_path = executable_path.resolve(strict=True)
            except OSError as exc:
                raise PodmanSupervisorError("Podman executable path could not be resolved.") from exc
            if not executable_path.is_file() or not os.access(executable_path, os.X_OK):
                raise PodmanSupervisorError("Podman executable must be a regular executable file.")
            self._podman = str(executable_path)
        else:
            # Explicit test doubles may use a synthetic path; production always
            # resolves and pins the executable before the first subprocess.
            self._podman = candidate
        self._command_timeout = command_timeout
        self._ceiling = host_ceiling or HostResourceCeiling()
        if not isinstance(self._ceiling, HostResourceCeiling):
            raise TypeError("host_ceiling must be a HostResourceCeiling.")
        self._popen = popen_factory
        self._run = run_factory
        self._lock = RLock()
        state = Path(state_path).expanduser()
        state.parent.mkdir(parents=True, exist_ok=True)
        self._state_path = prepare_private_sqlite_path(state, encrypted=database_key is not None)
        self._database_key = database_key
        self._db = connect_database(self._state_path, timeout=5, encryption_key=database_key, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("PRAGMA trusted_schema=OFF")
        self._db.execute("""CREATE TABLE IF NOT EXISTS workers (
            job_id TEXT PRIMARY KEY, worker_id TEXT NOT NULL UNIQUE,
            container_name TEXT NOT NULL UNIQUE, spec_digest TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('created','running','stopped','unknown')),
            created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT,
            output_ref TEXT, output_bytes INTEGER NOT NULL DEFAULT 0,
            exit_code INTEGER, mounts_json TEXT NOT NULL DEFAULT '[]'
        )""")
        columns = {row["name"] for row in self._db.execute("PRAGMA table_info(workers)")}
        if "mounts_json" not in columns:
            self._db.execute("ALTER TABLE workers ADD COLUMN mounts_json TEXT NOT NULL DEFAULT '[]'")
        output_root = Path(output_directory) if output_directory else state.parent / "worker-output"
        self._outputs = EncryptedFileBlobStore(output_root, output_key, max_bytes=1_073_741_824)
        self._processes: dict[str, subprocess.Popen] = {}
        self._specs: dict[str, WorkerLaunchSpec] = {}
        if os.name != "posix":
            raise PodmanSupervisorError("Rootless Podman worker execution requires a POSIX host.")
        self._verify_rootless_runtime()

    def _env(self) -> dict[str, str]:
        allowed = {"PATH", "HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "TMPDIR"}
        return {k: v for k, v in os.environ.items() if k in allowed and isinstance(v, str)}

    def _command(self, *args: str, check: bool = True, binary: bool = False) -> subprocess.CompletedProcess:
        try:
            result = self._run(
                [self._podman, *args], capture_output=True, text=not binary,
                timeout=self._command_timeout, check=False, env=self._env(),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise PodmanSupervisorError("Podman command failed or timed out.") from exc
        if check and result.returncode != 0:
            # stderr can contain host paths, image references and runtime metadata;
            # keep it out of API-visible exceptions and durable audit records.
            raise PodmanSupervisorError(
                f"Podman command failed with exit status {result.returncode}."
            )
        return result

    def _verify_rootless_runtime(self) -> None:
        result = self._command("info", "--format", "json")
        try:
            info = json.loads(result.stdout)
            rootless = info["host"]["security"]["rootless"]
        except (ValueError, KeyError, TypeError) as exc:
            raise PodmanSupervisorError("Unable to verify Podman rootless mode.") from exc
        if rootless is not True:
            raise PodmanSupervisorError("NexusAI worker supervisor requires rootless Podman.")

    @staticmethod
    def _now() -> datetime:
        return datetime.now(timezone.utc)

    def _mount_args(self, spec: WorkerLaunchSpec) -> tuple[list[str], list[dict[str, object]]]:
        args: list[str] = []
        expected: list[dict[str, object]] = []
        for mount in spec.mounts:
            if mount.access != "read_only":
                raise PodmanSupervisorError("Host bind mounts must be read-only; writable output uses the isolated tmpfs.")
            if self._mount_resolver is None:
                raise PodmanSupervisorError("A trusted opaque-reference mount resolver is required.")
            source = Path(self._mount_resolver(mount.source_ref))
            if source.is_symlink() or not source.exists():
                raise PodmanSupervisorError("Mount source is missing or is a symbolic link.")
            resolved = source.resolve(strict=True)
            if not resolved.is_file() and not resolved.is_dir():
                raise PodmanSupervisorError("Mount source must be a regular file or directory.")
            if "," in str(resolved) or "," in mount.destination:
                raise PodmanSupervisorError("Mount paths containing Podman mount separators are prohibited.")
            mode = "ro" if mount.access == "read_only" else "rw"
            args.extend(["--mount", f"type=bind,src={resolved},dst={mount.destination},{mode}=true"])
            expected.append({"source": str(resolved), "destination": mount.destination, "rw": mount.access == "read_write"})
        return args, expected

    def _record_by_container(self, container: str) -> sqlite3.Row:
        row = self._db.execute("SELECT * FROM workers WHERE container_name=?", (container,)).fetchone()
        if row is None:
            raise KeyError(container)
        return row

    def _record(self, job_id: str) -> sqlite3.Row:
        row = self._db.execute("SELECT * FROM workers WHERE job_id=?", (job_id,)).fetchone()
        if row is None:
            raise KeyError(job_id)
        return row

    def provision(self, spec: WorkerLaunchSpec) -> str:
        if not isinstance(spec, WorkerLaunchSpec):
            raise TypeError("spec must be a WorkerLaunchSpec.")
        if EXECUTABLE_ADAPTERS.executable_for(spec.adapter_id) != spec.executable:
            raise PodmanSupervisorError("Worker executable does not match the curated adapter registry.")
        if not self._ceiling.permits(spec.limits, spec.budget):
            raise PodmanSupervisorError("Worker request exceeds the supervisor's host resource ceiling.")
        if spec.network.allowed_destinations or spec.network.allow_dns or spec.network.allow_control_plane:
            raise PodmanSupervisorError("This supervisor is network-disabled; requested egress is unsupported.")
        if spec.network.redirect_revalidation_required is not True or spec.network.destination_pinning_required is not True:
            raise PodmanSupervisorError("Network policy must retain redirect and destination pinning requirements.")
        with self._lock:
            existing = self._db.execute("SELECT * FROM workers WHERE job_id=?", (spec.job_id,)).fetchone()
            if existing is not None:
                if existing["spec_digest"] != spec.spec_digest:
                    raise PodmanSupervisorError("Job ID is already bound to a different worker specification.")
                return existing["container_name"]
            active = self._db.execute("SELECT count(*) FROM workers WHERE state IN ('created','running')").fetchone()[0]
            if active >= self._ceiling.max_concurrency:
                raise PodmanSupervisorError("Supervisor concurrency ceiling has been reached.")
            worker_id = uuid.uuid4().hex
            container = f"nexusai-{spec.job_id}"
            created = self._now().isoformat()
            mount_args, expected_mounts = self._mount_args(spec)
            args = [
                "create", "--pull=never", "--name", container,
                "--label", f"nexusai.managed=true",
                "--label", f"nexusai.job_id={spec.job_id}",
                "--label", f"nexusai.worker_id={worker_id}",
                "--label", f"nexusai.spec_digest={spec.spec_digest}",
                "--network=none", "--read-only", "--cap-drop=ALL",
                "--security-opt=no-new-privileges", "--pid=private", "--ipc=private", "--uts=private",
                "--pids-limit", str(spec.limits.process_count),
                "--memory", str(spec.limits.memory_bytes), "--memory-swap", str(spec.limits.memory_bytes),
                "--cpus", f"{spec.limits.cpu_millicores / 1000:.3f}",
                "--ulimit", f"fsize={spec.limits.file_size_bytes}:{spec.limits.file_size_bytes}",
                "--ulimit", "nofile=256:256",
                "--user", "65532:65532",
                "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=67108864,uid=65532,gid=65532",
                "--tmpfs", f"/output:rw,noexec,nosuid,nodev,size={spec.limits.output_bytes},uid=65532,gid=65532",
                *mount_args,
                "--entrypoint", "/usr/bin/sleep",
                spec.image_digest, "86400",
            ]
            self._command(*args)
            try:
                self._db.execute(
                    "INSERT INTO workers(job_id,worker_id,container_name,spec_digest,state,created_at,mounts_json) VALUES(?,?,?,?,?,?,?)",
                    (spec.job_id, worker_id, container, spec.spec_digest, "created", created, json.dumps(expected_mounts, sort_keys=True)),
                )
            except Exception:
                if not self._stop_container(container, force=True):
                    raise WorkerTerminationUnconfirmed(
                        "Podman created a worker whose inventory write failed; removal could not be confirmed."
                    )
                raise
            self._specs[spec.job_id] = spec
            return container

    def _inspect(self, container: str) -> dict:
        result = self._command("inspect", container)
        try:
            data = json.loads(result.stdout)
            if isinstance(data, list) and len(data) == 1:
                data = data[0]
            if not isinstance(data, dict):
                raise ValueError("Unexpected inspect response.")
            return data
        except (ValueError, TypeError) as exc:
            raise PodmanSupervisorError("Podman inspect response is invalid.") from exc

    def _verified_config(self, spec: WorkerLaunchSpec, container: str) -> dict:
        data = self._inspect(container)
        config = data.get("Config") or {}
        host = data.get("HostConfig") or {}
        labels = config.get("Labels") or {}
        state = data.get("State") or {}
        if labels.get("nexusai.job_id") != spec.job_id or labels.get("nexusai.spec_digest") != spec.spec_digest:
            raise PodmanSupervisorError("Container identity labels do not match the authorized job.")
        if config.get("Image") != spec.image_digest and data.get("ImageName") != spec.image_digest:
            # Podman may report a local image ID; the immutable requested digest
            # is also recorded in the supervisor's signed inventory.
            image_digest = data.get("ImageDigest")
            if image_digest != spec.image_digest:
                raise PodmanSupervisorError("Container image digest could not be verified.")
        security = host.get("SecurityOpt") or []
        cap_drop = host.get("CapDrop") or []
        expected_mounts = json.loads(self._record_by_container(container)["mounts_json"])
        actual_mounts = [
            {"source": item.get("Source"), "destination": item.get("Destination"), "rw": item.get("RW") is True}
            for item in (data.get("Mounts") or []) if item.get("Type") == "bind"
        ]
        if sorted(actual_mounts, key=lambda x: x["destination"]) != sorted(expected_mounts, key=lambda x: x["destination"]):
            raise PodmanSupervisorError("Container bind mounts differ from the exact authorized mount list.")
        tmpfs = host.get("Tmpfs") or {}
        if set(tmpfs) != {"/tmp", "/output"} or any(
            not all(flag in str(value) for flag in ("noexec", "nosuid", "nodev", "uid=65532", "gid=65532"))
            for value in tmpfs.values()
        ):
            raise PodmanSupervisorError("Container tmpfs mounts do not match the restricted worker layout.")
        ulimits = {item.get("Name"): item for item in (host.get("Ulimits") or []) if isinstance(item, dict)}
        fsize = ulimits.get("fsize", {})
        nofile = ulimits.get("nofile", {})
        try:
            tmp_output_size = next(
                int(part.split("=", 1)[1])
                for part in str(tmpfs["/output"]).split(",") if part.startswith("size=")
            )
            tmp_tmp_size = next(
                int(part.split("=", 1)[1])
                for part in str(tmpfs["/tmp"]).split(",") if part.startswith("size=")
            )
        except (KeyError, StopIteration, ValueError):
            raise PodmanSupervisorError("Worker tmpfs size limits could not be verified.")
        pids_limit = int(host.get("PidsLimit") or 0)
        memory_limit = int(host.get("Memory") or 0)
        memory_swap = int(host.get("MemorySwap") or 0)
        cpu_limit = int(host.get("NanoCpus") or 0)
        fsize_soft, fsize_hard = int(fsize.get("Soft") or 0), int(fsize.get("Hard") or 0)
        nofile_soft, nofile_hard = int(nofile.get("Soft") or 0), int(nofile.get("Hard") or 0)
        if (
            not 0 < fsize_soft <= spec.limits.file_size_bytes
            or not 0 < fsize_hard <= spec.limits.file_size_bytes
            or not 0 < nofile_soft <= 256 or not 0 < nofile_hard <= 256
            or not 0 < pids_limit <= spec.limits.process_count
            or not 0 < memory_limit <= spec.limits.memory_bytes
            or not 0 < memory_swap <= spec.limits.memory_bytes
            or not 0 < cpu_limit <= spec.limits.cpu_millicores * 1_000_000
            or tmp_output_size != spec.limits.output_bytes
            or tmp_tmp_size != 67_108_864
            or host.get("NetworkMode") != "none"
            or host.get("ReadonlyRootfs") is not True
            or "ALL" not in cap_drop
            or not any("no-new-privileges" in str(item) for item in security)
            or str(config.get("User", "")) not in {"65532:65532", "65532"}
            or host.get("PidMode") == "host" or host.get("IpcMode") == "host"
            or host.get("UTSMode") == "host" or host.get("Privileged") is True
            or (host.get("Devices") or [])
            or any("unconfined" in str(item).lower() for item in security)
        ):
            raise PodmanSupervisorError("Podman did not enforce every required isolation/resource control.")
        if state.get("Running") not in {False, True}:
            raise PodmanSupervisorError("Podman worker state is unknown.")
        return data

    def _attestation_payload(self, values: Mapping[str, object]) -> bytes:
        return json.dumps(values, sort_keys=True, separators=(",", ":")).encode()

    def attest(self, worker_handle: str, *, challenge: str) -> IsolationAttestation:
        row = self._db.execute("SELECT * FROM workers WHERE container_name=?", (worker_handle,)).fetchone()
        if row is None:
            raise PodmanSupervisorError("Unknown worker handle.")
        spec = self._specs.get(row["job_id"])
        if spec is None:
            raise PodmanSupervisorError("Worker specification is not present in this supervisor process.")
        if not isinstance(challenge, str) or not challenge or len(challenge) > 256:
            raise ValueError("A bounded one-time challenge is required.")
        self._verified_config(spec, worker_handle)
        issued = self._now()
        expires = issued + timedelta(seconds=60)
        fields = {
            "worker_id": row["worker_id"], "supervisor_id": self.supervisor_id,
            "spec_digest": spec.spec_digest, "issued_at": issued.isoformat(),
            "expires_at": expires.isoformat(), "nonce": challenge,
            "image_digest": spec.image_digest, "network_isolated": True,
            "egress_allowlist_enforced": True, "filesystem_isolated": True,
            "read_only_root": True, "privilege_escalation_blocked": True,
            "capabilities_dropped": True, "resource_limits_enforced": True,
            "process_tree_contained": True, "secret_isolation_enforced": True,
        }
        signature = hmac.new(self._key, self._attestation_payload(fields), hashlib.sha256).hexdigest()
        return IsolationAttestation(
            worker_id=fields["worker_id"], supervisor_id=self.supervisor_id,
            spec_digest=spec.spec_digest, issued_at=issued, expires_at=expires,
            nonce=challenge, signature=signature, image_digest=spec.image_digest,
            network_isolated=True, egress_allowlist_enforced=True,
            filesystem_isolated=True, read_only_root=True,
            privilege_escalation_blocked=True, capabilities_dropped=True,
            resource_limits_enforced=True, process_tree_contained=True,
            secret_isolation_enforced=True,
        )

    def verify_attestation(self, attestation: IsolationAttestation, *, worker_handle: str, challenge: str) -> bool:
        if not isinstance(attestation, IsolationAttestation) or attestation.supervisor_id != self.supervisor_id:
            return False
        row = self._db.execute("SELECT * FROM workers WHERE container_name=?", (worker_handle,)).fetchone()
        if row is None:
            return False
        spec = self._specs.get(row["job_id"])
        if spec is None or attestation.worker_id != row["worker_id"] or attestation.nonce != challenge:
            return False
        fields = {
            "worker_id": attestation.worker_id, "supervisor_id": attestation.supervisor_id,
            "spec_digest": attestation.spec_digest, "issued_at": attestation.issued_at.isoformat(),
            "expires_at": attestation.expires_at.isoformat(), "nonce": attestation.nonce,
            "image_digest": attestation.image_digest, "network_isolated": attestation.network_isolated,
            "egress_allowlist_enforced": attestation.egress_allowlist_enforced,
            "filesystem_isolated": attestation.filesystem_isolated, "read_only_root": attestation.read_only_root,
            "privilege_escalation_blocked": attestation.privilege_escalation_blocked,
            "capabilities_dropped": attestation.capabilities_dropped,
            "resource_limits_enforced": attestation.resource_limits_enforced,
            "process_tree_contained": attestation.process_tree_contained,
            "secret_isolation_enforced": attestation.secret_isolation_enforced,
        }
        expected = hmac.new(self._key, self._attestation_payload(fields), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, attestation.signature) and attestation.satisfies(spec)

    def start(self, worker_handle: str, spec: WorkerLaunchSpec) -> bool:
        with self._lock:
            row = self._record(spec.job_id)
            if row["container_name"] != worker_handle or row["spec_digest"] != spec.spec_digest:
                return False
            if row["state"] != "created":
                return False
            self._verified_config(spec, worker_handle)
            self._command("start", worker_handle)
            command = [
                self._podman, "exec", "--user", "65532:65532",
                worker_handle, spec.executable, *spec.argv[1:],
            ]
            try:
                process = self._popen(
                    command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, env=self._env(), start_new_session=True,
                    close_fds=True, bufsize=0,
                )
            except OSError as exc:
                if not self._stop_container(worker_handle, force=True):
                    raise WorkerTerminationUnconfirmed(
                        "Adapter process creation failed and container cleanup could not be confirmed."
                    ) from exc
                self._db.execute(
                    "UPDATE workers SET state='stopped',finished_at=? WHERE job_id=?",
                    (self._now().isoformat(), spec.job_id),
                )
                raise PodmanSupervisorError("Unable to start the isolated adapter process.") from exc
            self._processes[spec.job_id] = process
            self._specs[spec.job_id] = spec
            try:
                self._db.execute(
                    "UPDATE workers SET state='running',started_at=? WHERE job_id=?",
                    (self._now().isoformat(), spec.job_id),
                )
            except Exception:
                if not self.kill(worker_handle, reason="inventory_update_failed"):
                    raise WorkerTerminationUnconfirmed(
                        "Worker inventory update failed and process/container cleanup could not be confirmed."
                    )
                raise
            return True

    def _stop_container(self, container: str, *, force: bool) -> bool:
        if force:
            self._command("kill", "--signal", "KILL", container, check=False)
        else:
            self._command("stop", "--time", "2", container, check=False)
        self._command("rm", "--force", container, check=False)
        result = self._command("inspect", container, check=False)
        if result.returncode == 0:
            return False
        detail = f"{result.stderr or ''} {result.stdout or ''}".lower()
        return any(marker in detail for marker in ("not found", "no such container", "no container with name"))

    def terminate(self, worker_handle: str, *, reason: str) -> bool:
        row = self._db.execute("SELECT * FROM workers WHERE container_name=?", (worker_handle,)).fetchone()
        if row is None:
            return False
        process = self._processes.get(row["job_id"])
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=3)
            except ProcessLookupError:
                pass
            except (OSError, subprocess.TimeoutExpired):
                # Continue with the container stop; process-tree cleanup is
                # not considered complete until both layers are confirmed.
                pass
        container_removed = self._stop_container(worker_handle, force=False)
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                pass
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                return False
        confirmed = container_removed and (process is None or process.poll() is not None)
        if confirmed:
            self._db.execute(
                "UPDATE workers SET state='stopped',finished_at=? WHERE job_id=?",
                (self._now().isoformat(), row["job_id"]),
            )
        return confirmed

    def kill(self, worker_handle: str, *, reason: str) -> bool:
        row = self._db.execute("SELECT * FROM workers WHERE container_name=?", (worker_handle,)).fetchone()
        if row is None:
            return False
        process = self._processes.get(row["job_id"])
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                pass
        container_removed = self._stop_container(worker_handle, force=True)
        if process is not None and process.poll() is None:
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                return False
        confirmed = container_removed and (process is None or process.poll() is not None)
        if confirmed:
            self._db.execute(
                "UPDATE workers SET state='stopped',finished_at=? WHERE job_id=?",
                (self._now().isoformat(), row["job_id"]),
            )
        return confirmed

    def wait(self, worker_handle: str, *, timeout_seconds: int, execution_guard: Callable[[], bool]) -> WorkerResult:
        row = self._db.execute("SELECT * FROM workers WHERE container_name=?", (worker_handle,)).fetchone()
        if row is None:
            raise PodmanSupervisorError("Unknown worker handle.")
        spec = self._specs.get(row["job_id"])
        process = self._processes.get(row["job_id"])
        if spec is None or process is None:
            raise WorkerTerminationUnconfirmed("Worker process cannot be safely reconciled in this process.")
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= spec.limits.timeout_seconds:
            raise ValueError("timeout_seconds exceeds the authorized worker timeout.")
        started = datetime.fromisoformat(row["started_at"])
        deadline = time.monotonic() + timeout_seconds
        output = bytearray()
        status = "failed"
        error_code = None
        stream = process.stdout
        selector = selectors.DefaultSelector()
        if stream is not None:
            try:
                selector.register(stream, selectors.EVENT_READ)
            except (OSError, ValueError):
                # In-memory test streams and non-selectable pipes are drained
                # after process completion; never let selector setup abort wait.
                pass
        try:
            while process.poll() is None:
                if time.monotonic() >= deadline:
                    status, error_code = "timed_out", "worker_timeout"
                    break
                try:
                    permitted = execution_guard()
                except Exception:
                    permitted = False
                if permitted is not True:
                    status, error_code = "cancelled", "execution_guard_denied"
                    break
                if selector.get_map():
                    for key, _ in selector.select(timeout=0.2):
                        chunk = key.fileobj.read1(65536)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        output.extend(chunk)
                        if len(output) > spec.limits.output_bytes:
                            status, error_code = "partial", "output_limit_exceeded"
                            break
                else:
                    time.sleep(0.05)
                if error_code:
                    break
            if error_code:
                if not self.kill(worker_handle, reason=error_code):
                    raise WorkerTerminationUnconfirmed("Worker termination could not be confirmed.")
            else:
                # Drain only with a bounded wait. A scanner can leave a child
                # holding the inherited pipe open after its main process exits.
                if selector.get_map():
                    drain_deadline = time.monotonic() + 1.0
                    while selector.get_map() and time.monotonic() < drain_deadline:
                        for key, _ in selector.select(timeout=0.1):
                            chunk = key.fileobj.read1(65536)
                            if not chunk:
                                selector.unregister(key.fileobj)
                                continue
                            output.extend(chunk)
                            if len(output) > spec.limits.output_bytes:
                                status, error_code = "partial", "output_limit_exceeded"
                                break
                        if error_code:
                            break
                    if selector.get_map() and error_code is None:
                        status, error_code = "partial", "output_drain_timeout"
                elif isinstance(stream, io.BytesIO):
                    output.extend(stream.read(spec.limits.output_bytes + 1 - len(output)))
                    if len(output) > spec.limits.output_bytes:
                        status, error_code = "partial", "output_limit_exceeded"
                elif stream is not None:
                    status, error_code = "partial", "output_drain_unavailable"
                if error_code:
                    if not self.kill(worker_handle, reason=error_code):
                        raise WorkerTerminationUnconfirmed("Worker termination could not be confirmed.")
                else:
                    exit_code = process.wait(timeout=2)
                    status = "succeeded" if exit_code == 0 else "failed"
                    try:
                        output.extend(self._collect_output_files(worker_handle, spec))
                        if len(output) > spec.limits.output_bytes:
                            status, error_code = "partial", "output_limit_exceeded"
                    except PodmanSupervisorError:
                        if exit_code == 0:
                            status, error_code = "partial", "output_collection_failed"
                    if not self.terminate(worker_handle, reason="execution_complete"):
                        raise WorkerTerminationUnconfirmed("Container cleanup could not be confirmed.")
            exit_code = process.poll()
            output_ref = self._outputs.put(bytes(output[:spec.limits.output_bytes]), media_type="application/octet-stream") if output else None
            finished = self._now()
            self._db.execute(
                "UPDATE workers SET state='stopped',finished_at=?,output_ref=?,output_bytes=?,exit_code=? WHERE job_id=?",
                (finished.isoformat(), output_ref, min(len(output), spec.limits.output_bytes), exit_code, row["job_id"]),
            )
            return WorkerResult(
                worker_id=row["worker_id"], job_id=row["job_id"], status=status,
                output_ref=output_ref, output_bytes=min(len(output), spec.limits.output_bytes),
                exit_code=exit_code, started_at=started, finished_at=finished,
                error_code=error_code,
            )
        finally:
            selector.close()
            if stream is not None:
                stream.close()

    def read_output(self, worker_handle: str, output_ref: str, *, max_bytes: int) -> bytes:
        row = self._db.execute("SELECT * FROM workers WHERE container_name=?", (worker_handle,)).fetchone()
        if row is None or row["state"] != "stopped" or row["output_ref"] != output_ref:
            raise KeyError("Output reference is not bound to a completed worker.")
        if type(max_bytes) is not int or max_bytes < 0 or row["output_bytes"] > max_bytes:
            raise ValueError("Output exceeds the caller's maximum byte limit.")
        content = self._outputs.get(output_ref)
        if len(content) != row["output_bytes"]:
            raise PodmanSupervisorError("Encrypted worker output size does not match supervisor metadata.")
        return content

    def read_output_for_job(self, job_id: str, *, max_bytes: int) -> bytes:
        """Read completed encrypted output using only a durable job ID.

        This is the server-side loader intended for WorkerOutputAccessService.
        It resolves the opaque output reference internally and enforces the
        caller's byte cap before decrypting/returning the blob.
        """
        if not isinstance(job_id, str) or not job_id.strip() or len(job_id) > 256:
            raise ValueError("job_id must be a non-empty bounded string.")
        if type(max_bytes) is not int or not 0 <= max_bytes <= 4_194_304:
            raise ValueError("max_bytes must be between 0 and 4 MiB.")
        with self._lock:
            row = self._db.execute(
                "SELECT container_name, output_ref, output_bytes, state FROM workers WHERE job_id=?",
                (job_id,),
            ).fetchone()
            if row is None or row["state"] != "stopped" or not row["output_ref"]:
                raise KeyError("Completed worker output is unavailable.")
            if row["output_bytes"] > max_bytes:
                raise ValueError("Output exceeds the caller's maximum byte limit.")
            return self.read_output(
                row["container_name"], row["output_ref"], max_bytes=max_bytes,
            )

    def _collect_output_files(self, worker_handle: str, spec: WorkerLaunchSpec) -> bytes:
        paths: set[str] = set()
        args = spec.argv
        for index, arg in enumerate(args):
            candidate = arg.split("=", 1)[1] if "=/output/" in arg else arg
            if candidate.startswith("/output/"):
                paths.add(candidate)
            if arg == "--output-file-path" and index + 1 < len(args) and args[index + 1] == "/output":
                name_index = next(
                    (i + 1 for i, value in enumerate(args) if value == "--output-file-name" and i + 1 < len(args)),
                    None,
                )
                if name_index is not None:
                    paths.add("/output/" + args[name_index])
        content = bytearray()
        if paths:
            # Freeze the entire container before reading artifacts. A scanner
            # may leave background children behind after its exec process exits.
            paused = self._command("pause", worker_handle, check=False)
            if paused.returncode != 0:
                raise PodmanSupervisorError("Worker container could not be frozen before artifact collection.")
            inspected = self._command("inspect", worker_handle)
            try:
                state = json.loads(inspected.stdout)[0]["State"]
            except (json.JSONDecodeError, IndexError, KeyError, TypeError) as exc:
                raise PodmanSupervisorError("Paused worker state could not be verified.") from exc
            if state.get("Paused") is not True or state.get("Running") is not True:
                raise PodmanSupervisorError("Worker container is not confirmed paused.")
        for value in sorted(paths):
            path = PurePosixPath(value)
            if not path.is_absolute() or path.parts[:2] != ("/", "output") or ".." in path.parts:
                raise PodmanSupervisorError("Adapter output path is outside the worker output volume.")
            if len(str(path)) > 256 or "," in str(path):
                raise PodmanSupervisorError("Adapter output path is invalid.")
            remaining = spec.limits.output_bytes - len(content)
            if remaining <= 0:
                raise PodmanSupervisorError("Worker report files exceed the output ceiling.")
            copied = self._command(
                "cp", f"{worker_handle}:{path}", "-", check=False, binary=True,
            )
            archive = copied.stdout if isinstance(copied.stdout, bytes) else b""
            if copied.returncode != 0 or len(archive) > remaining + 65536:
                raise PodmanSupervisorError("Worker report archive failed or exceeded its bounded size.")
            try:
                with tarfile.open(fileobj=io.BytesIO(archive), mode="r:*") as bundle:
                    members = bundle.getmembers()
                    if len(members) != 1:
                        raise PodmanSupervisorError("Worker report archive must contain exactly one entry.")
                    member = members[0]
                    if (
                        not member.isfile() or member.issym() or member.islnk()
                        or member.size < 0 or member.size > remaining
                        or PurePosixPath(member.name).name != path.name
                        or ".." in PurePosixPath(member.name).parts
                    ):
                        raise PodmanSupervisorError("Worker report archive contains an unsafe entry.")
                    source = bundle.extractfile(member)
                    if source is None:
                        raise PodmanSupervisorError("Worker report archive entry could not be read.")
                    with source:
                        report = source.read(remaining + 1)
                    if len(report) != member.size or len(report) > remaining:
                        raise PodmanSupervisorError("Worker report file exceeded its declared size.")
            except (tarfile.TarError, OSError) as exc:
                raise PodmanSupervisorError("Worker report archive is malformed.") from exc
            content.extend(report)
        return bytes(content)

    def _snapshot_payload(self, job_id: str, state: str, inspected: datetime, worker_id: str | None, digest: str | None) -> bytes:
        return json.dumps({
            "job_id": job_id, "supervisor_id": self.supervisor_id, "state": state,
            "inspected_at": inspected.isoformat(), "worker_id": worker_id, "spec_digest": digest,
        }, sort_keys=True, separators=(",", ":")).encode()

    def inspect_job(self, job_id: str) -> WorkerRecoverySnapshot:
        row = self._db.execute("SELECT * FROM workers WHERE job_id=?", (job_id,)).fetchone()
        inspected = self._now()
        if row is None:
            state, worker_id, digest = "unknown", None, None
        else:
            result = self._command("inspect", row["container_name"], check=False)
            if result.returncode != 0:
                state, worker_id, digest = "unknown", None, None
            else:
                try:
                    data = json.loads(result.stdout)
                    if isinstance(data, list):
                        data = data[0] if len(data) == 1 else {}
                    config = data.get("Config") or {}
                    labels = config.get("Labels") or {}
                    runtime_state = data.get("State")
                    running = runtime_state.get("Running") if isinstance(runtime_state, dict) else None
                    identity_matches = (
                        labels.get("nexusai.job_id") == job_id
                        and labels.get("nexusai.worker_id") == row["worker_id"]
                        and labels.get("nexusai.spec_digest") == row["spec_digest"]
                    )
                    if not identity_matches or type(running) is not bool:
                        state, worker_id, digest = "unknown", None, None
                    else:
                        state = "running" if running else "stopped"
                        worker_id, digest = row["worker_id"], row["spec_digest"]
                except (ValueError, TypeError, AttributeError):
                    state, worker_id, digest = "unknown", None, None
        payload = self._snapshot_payload(job_id, state, inspected, worker_id, digest)
        signature = hmac.new(self._key, payload, hashlib.sha256).hexdigest()
        return WorkerRecoverySnapshot(
            job_id=job_id, supervisor_id=self.supervisor_id, state=state,
            inspected_at=inspected, worker_id=worker_id, spec_digest=digest,
            signature=signature,
        )

    def verify_recovery_snapshot(self, snapshot: WorkerRecoverySnapshot) -> bool:
        if not isinstance(snapshot, WorkerRecoverySnapshot) or snapshot.supervisor_id != self.supervisor_id:
            return False
        if abs((self._now() - snapshot.inspected_at).total_seconds()) > 60:
            return False
        payload = self._snapshot_payload(
            snapshot.job_id, snapshot.state, snapshot.inspected_at,
            snapshot.worker_id, snapshot.spec_digest,
        )
        expected = hmac.new(self._key, payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, snapshot.signature)

    def backup_to(self, destination: str | Path) -> str:
        with self._lock:
            if self._database_key is not None:
                return backup_encrypted_database(
                    self._state_path, destination, source_key=self._database_key
                )
            return backup_sqlite_connection(
                self._db, destination, source_path=self._state_path
            )

    def close(self) -> None:
        """Stop and verify removal of every managed container before closing state."""
        with self._lock:
            rows = self._db.execute(
                "SELECT container_name FROM workers WHERE state IN ('created','running')"
            ).fetchall()
            for row in rows:
                if not self.kill(row["container_name"], reason="supervisor_shutdown"):
                    raise WorkerTerminationUnconfirmed(
                        "Supervisor shutdown refused to close state while a worker may still be running."
                    )
            self._db.close()
