"""Owned, bounded Docker lifecycle for the offline native-tool preflight.

The Docker daemon is a trusted local supervisor. Container ownership is checked
before every destructive action; client termination never counts as cleanup.
No daemon is started, image pulled, host path mounted or credential inherited.
"""
from __future__ import annotations

import copy
import json
import math
import os
from pathlib import Path
import re
import stat
import tempfile
import uuid

from . import sandbox


IMAGE_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
CID_RE = re.compile(r"[0-9a-f]{64}\Z")
MEMORY = 512 * 1024 * 1024
PIDS = 128
USER = "65532:65532"
OWNER_LABEL = "io.piengine.owner"
RUN_LABEL = "io.piengine.run"
OWNER = "offline-native-tools-v1"
TMPFS = {
    "/workspace": "rw,nosuid,nodev,noexec,size=64m,nr_inodes=4096,mode=700,uid=65532,gid=65532",
    "/tmp": "rw,nosuid,nodev,noexec,size=16m,nr_inodes=1024,mode=700,uid=65532,gid=65532",
}
CHILD_ENV = (
    "PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/workspace/home",
    "CODEX_HOME=/workspace/home/.codex", "TMPDIR=/tmp", "LANG=C.UTF-8",
    "PYTHONDONTWRITEBYTECODE=1",
)
BOOTSTRAP = ("import os,time;os.umask(0o077);"
             "os.makedirs('/workspace/home/.codex',mode=0o700,exist_ok=True);"
             "time.sleep(300)")
WORKLOAD = ["-i", *CHILD_ENV, "/usr/local/bin/python3", "-I", "-S", "-c", BOOTSTRAP]


class ContainerRuntimeError(RuntimeError):
    """A bounded, non-secret error code; raw daemon diagnostics stay private."""


def _json_object(stdout, *, array=False):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    try:
        value = json.loads(stdout, object_pairs_hook=pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if array:
            if not isinstance(value, list) or len(value) != 1:
                raise ValueError()
            value = value[0]
        if not isinstance(value, dict):
            raise ValueError()
        return value
    except (ValueError, TypeError) as exc:
        raise ContainerRuntimeError("invalid_daemon_json") from exc


def _local_socket(path):
    if path is None:
        candidates = (Path.home() / ".docker/run/docker.sock", Path("/var/run/docker.sock"))
        path = next((item for item in candidates if item.exists()), None)
        if path is None:
            raise ContainerRuntimeError("local_docker_socket_unavailable")
    raw = os.fspath(path)
    if not raw.startswith("/") or "\x00" in raw or "://" in raw:
        raise ValueError("Docker socket must be an absolute local filesystem path")
    resolved = Path(raw).resolve(strict=True)
    if not stat.S_ISSOCK(resolved.stat().st_mode):
        raise ContainerRuntimeError("docker_endpoint_is_not_a_unix_socket")
    return str(resolved)


class DockerSession:
    """Create, validate, execute in, and remove exactly one owned container.

    ``exec_command`` returns a host argv for the caller's bounded RPC reader;
    ``env`` and ``cwd`` belong to this session's private Docker client config.
    Always call ``close`` (or use a context manager), including after RPC errors.
    """

    def __init__(self, image_id, socket_path=None):
        if not isinstance(image_id, str) or not IMAGE_RE.fullmatch(image_id):
            raise ValueError("an immutable sha256 image ID is required")
        self.image_id = image_id
        self.socket_path = _local_socket(socket_path)
        self._docker = sandbox.resolve_command(["docker"])[0]
        self._temporary = tempfile.TemporaryDirectory(prefix="pi-docker-client-")
        self.cwd = self._temporary.name
        self.env = sandbox.clean_env(self.cwd)
        self._config = Path(self.cwd) / "config"
        self._config.mkdir(mode=0o700)
        (self._config / "config.json").write_text("{}\n", encoding="utf-8")
        (self._config / "config.json").chmod(0o600)
        self._base = [self._docker, "--config", str(self._config),
                      "--host", "unix://" + self.socket_path]
        self._nonce = uuid.uuid4().hex
        self._name = "pi-native-" + self._nonce
        self._cid = None
        self._attempted = False
        self._creation_resolved = False
        self._closed = False
        self._running = False
        self._report = {"kind": "docker_native_tool_session", "state": "new",
                        "image_id": image_id, "container_id": None,
                        "recovery_identity": {"name": self._name, "labels": {
                            OWNER_LABEL: OWNER, RUN_LABEL: self._nonce}},
                        "policy_verified": False, "cleanup_verified": False,
                        "credentials_loaded": False, "host_mounts_requested": False,
                        "errors": [], "policy": {
                            "network": "none", "user": USER, "read_only_root": True,
                            "memory_bytes": MEMORY, "memory_swap_bytes": MEMORY,
                            "pids_limit": PIDS, "cpus": 1,
                            "workspace_bytes": 64 * 1024 * 1024,
                            "tmp_bytes": 16 * 1024 * 1024, "shm_bytes": 8 * 1024 * 1024,
                            "idle_workload_seconds": 300, "model_access": False}}

    def _error(self, code):
        if code not in self._report["errors"]:
            self._report["errors"].append(code)

    def _invoke(self, args, *, timeout=10, max_output=1024 * 1024):
        return sandbox.run_process([*self._base, *args], cwd=self.cwd, env=self.env,
                                   timeout=timeout, max_output=max_output)

    @staticmethod
    def _successful(result):
        return result.returncode == 0 and result.error is None

    def _required(self, args, *, code, timeout=10):
        result = self._invoke(args, timeout=timeout)
        if not self._successful(result):
            raise ContainerRuntimeError(code)
        return result.stdout

    def _inspect(self, identifier):
        result = self._invoke(["inspect", "--type", "container", identifier])
        if self._successful(result):
            return _json_object(result.stdout, array=True)
        missing = re.compile(r"(?:Error(?: response from daemon)?: )?No such "
                             r"(?:container|object): " + re.escape(identifier) + r"\s*\Z",
                             re.IGNORECASE)
        if (result.returncode == 1 and result.stdout.strip() in ("", "[]")
                and missing.fullmatch(result.stderr.strip())):
            return None
        raise ContainerRuntimeError("container_inspection_unavailable")

    def _owned(self, value, expected_cid=None):
        if not isinstance(value, dict):
            return False
        cid = value.get("Id")
        labels = value.get("Config", {}).get("Labels") or {}
        return (isinstance(cid, str) and CID_RE.fullmatch(cid) is not None
                and (expected_cid is None or cid == expected_cid)
                and value.get("Name") == "/" + self._name
                and isinstance(labels, dict) and labels.get(OWNER_LABEL) == OWNER
                and labels.get(RUN_LABEL) == self._nonce)

    def _validate_daemon_and_image(self):
        info = _json_object(self._required(["info", "--format", "{{json .}}"],
                                          code="local_docker_daemon_unavailable"))
        if (info.get("OSType") != "linux" or str(info.get("CgroupVersion")) != "2"
                or any(info.get(name) is not True for name in (
                    "MemoryLimit", "SwapLimit", "CpuCfsPeriod", "CpuCfsQuota", "PidsLimit"))
                or not any("name=seccomp" in item for item in info.get("SecurityOptions", [])
                           if isinstance(item, str))):
            raise ContainerRuntimeError("required_daemon_isolation_unavailable")
        self._report["daemon"] = {key: info.get(key) for key in
                                  ("OSType", "Architecture", "ServerVersion", "CgroupVersion")}
        image = _json_object(self._required(["image", "inspect", self.image_id],
                                           code="immutable_image_unavailable"), array=True)
        config = image.get("Config") or {}
        health = config.get("Healthcheck") or {}
        if (image.get("Id") != self.image_id or image.get("Os") != "linux"
                or config.get("Volumes") or (health and health.get("Test") != ["NONE"])):
            raise ContainerRuntimeError("image_policy_rejected")
        self._report["image_architecture"] = image.get("Architecture")
        labels = config.get("Labels") or {}
        self._report["image_provenance"] = {
            name: labels[name] for name in ("org.pi-engine.codex.version", "org.pi-engine.codex.sha256")
            if isinstance(labels.get(name), str) and len(labels[name]) <= 256
        }

    def _create_args(self):
        args = ["create", "--name", self._name,
                "--label", OWNER_LABEL + "=" + OWNER,
                "--label", RUN_LABEL + "=" + self._nonce,
                "--pull", "never", "--read-only", "--user", USER,
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true",
                "--security-opt", "seccomp=builtin", "--network", "none",
                "--ipc", "private", "--cgroupns", "private", "--pids-limit", str(PIDS),
                "--cpus", "1", "--memory", str(MEMORY), "--memory-swap", str(MEMORY),
                "--shm-size", str(8 * 1024 * 1024), "--ulimit", "core=0:0",
                "--ulimit", "nofile=256:256", "--init", "--restart", "no",
                "--no-healthcheck", "--log-driver", "none"]
        for path, options in TMPFS.items():
            args.extend(["--tmpfs", path + ":" + options])
        return [*args, "--workdir", "/workspace", "--entrypoint", "/usr/bin/env",
                self.image_id, *WORKLOAD]

    def _verify_policy(self, value):
        self._report["policy_verified"] = False
        if not self._owned(value, self._cid):
            raise ContainerRuntimeError("container_ownership_mismatch")
        config, host = value.get("Config") or {}, value.get("HostConfig") or {}
        exact = {"ReadonlyRootfs": True, "Privileged": False, "NetworkMode": "none",
                 "IpcMode": "private", "CgroupnsMode": "private", "NanoCpus": 1000000000,
                 "Memory": MEMORY, "MemorySwap": MEMORY, "PidsLimit": PIDS,
                 "Init": True, "ShmSize": 8 * 1024 * 1024, "Tmpfs": TMPFS,
                 "RestartPolicy": {"Name": "no", "MaximumRetryCount": 0},
                 "LogConfig": {"Type": "none", "Config": {}}}
        empty = ("Binds", "Mounts", "VolumesFrom", "Devices", "DeviceRequests",
                 "DeviceCgroupRules", "PortBindings", "CapAdd", "GroupAdd", "Links",
                 "ExtraHosts", "PidMode", "UTSMode", "UsernsMode")
        security = host.get("SecurityOpt") or []
        if (value.get("Image") != self.image_id or config.get("Image") != self.image_id
                or config.get("User") != USER or config.get("WorkingDir") != "/workspace"
                or config.get("Entrypoint") != ["/usr/bin/env"] or config.get("Cmd") != WORKLOAD
                or config.get("Tty") is not False or config.get("OpenStdin") is not False
                or config.get("Volumes") or config.get("Healthcheck", {}).get("Test") != ["NONE"]
                or any(host.get(key) != expected for key, expected in exact.items())
                or any(host.get(key) for key in empty)
                or host.get("PublishAllPorts") is not False
                or host.get("OomKillDisable") not in (None, False)
                or host.get("OomScoreAdj", 0) != 0
                or host.get("CapDrop") != ["ALL"]
                or len(security) != 2 or set(security) != {"no-new-privileges=true", "seccomp=builtin"}):
            raise ContainerRuntimeError("container_policy_mismatch")
        ulimits = host.get("Ulimits") or []
        expected_limits = {("core", 0, 0), ("nofile", 256, 256)}
        if (len(ulimits) != 2 or any(not isinstance(item, dict) for item in ulimits)
                or {(item.get("Name"), item.get("Soft"), item.get("Hard"))
                    for item in ulimits} != expected_limits):
            raise ContainerRuntimeError("container_ulimits_mismatch")
        for mount in value.get("Mounts") or []:
            if (not isinstance(mount, dict) or mount.get("Type") != "tmpfs"
                    or mount.get("Destination") not in TMPFS or mount.get("Source")):
                raise ContainerRuntimeError("container_mounts_mismatch")
        networks = value.get("NetworkSettings", {}).get("Networks") or {}
        if set(networks) != {"none"} or any(networks["none"].get(key) for key in (
                "IPAddress", "GlobalIPv6Address", "Gateway", "IPv6Gateway")):
            raise ContainerRuntimeError("container_network_mismatch")
        self._report["policy_verified"] = True

    def create(self):
        if self._closed or self._attempted:
            raise ContainerRuntimeError("session_already_used")
        try:
            self._validate_daemon_and_image()
            self._attempted = True
            self._report["state"] = "creating"
            stdout = self._required(self._create_args(), code="container_create_failed", timeout=30)
            cid = stdout.strip()
            if not CID_RE.fullmatch(cid):
                raise ContainerRuntimeError("invalid_created_container_id")
            self._cid = cid
            self._creation_resolved = True
            self._report["container_id"] = cid
            self._report["state"] = "created"
            value = self._inspect(cid)
            self._verify_policy(value)
            self._required(["start", cid], code="container_start_failed", timeout=30)
            running = self._inspect(cid)
            self._verify_policy(running)
            if running.get("State", {}).get("Running") is not True:
                raise ContainerRuntimeError("container_not_running")
            self._running = True
            self._report["state"] = "running"
            return self
        except BaseException as exc:
            self._error(str(exc) if isinstance(exc, ContainerRuntimeError) else "container_setup_failed")
            self.close()
            raise

    def exec_command(self, argv):
        if not self._running or self._closed:
            raise ContainerRuntimeError("container_not_running")
        if (not isinstance(argv, (list, tuple)) or not argv
                or any(not isinstance(item, str) or not item or "\x00" in item for item in argv)
                or not argv[0].startswith("/") or sum(len(item) for item in argv) > 256 * 1024):
            raise ValueError("a bounded argv with an absolute executable is required")
        return [*self._base, "exec", "--interactive", "--user", USER, "--workdir", "/workspace",
                self._cid, "/usr/bin/env", "-i", *CHILD_ENV, *argv]

    def run(self, argv, *, timeout=15, max_output=256 * 1024):
        if (isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0
                or type(max_output) is not int or max_output <= 0):
            raise ValueError("positive finite timeout and output limit required")
        return sandbox.run_process(self.exec_command(argv), cwd=self.cwd, env=self.env,
                                   timeout=timeout, max_output=max_output)

    def close(self):
        if self._closed:
            return self._report["cleanup_verified"]
        self._running = False
        verified = False
        try:
            if not self._attempted:
                verified = True
            else:
                value = self._inspect(self._cid or self._name)
                if value is None:
                    # A disconnected/timed-out create request can still finish
                    # in the daemon after this observation. Absence proves
                    # cleanup only after creation was acknowledged or we saw
                    # and removed its exact owned object. Retain the private
                    # client context so a later close() can reconcile by name.
                    verified = self._creation_resolved
                    if not verified:
                        self._error("create_outcome_unresolved")
                elif not self._owned(value, self._cid):
                    self._error("cleanup_ownership_mismatch")
                else:
                    self._cid = value["Id"]
                    self._creation_resolved = True
                    self._report["container_id"] = self._cid
                    self._invoke(["rm", "--force", self._cid], timeout=10)
                    verified = self._inspect(self._cid) is None
                    if not verified:
                        self._error("owned_container_still_exists")
        except Exception:
            self._error("cleanup_unverified")
        self._report["cleanup_verified"] = verified
        self._report["state"] = "closed" if verified else "cleanup_failed"
        if verified:
            self._closed = True
            self._temporary.cleanup()
        return verified

    def report(self):
        return copy.deepcopy(self._report)

    def __enter__(self):
        return self.create()

    def __exit__(self, exc_type, exc, traceback):
        self.close()
        return False
