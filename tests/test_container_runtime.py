"""Lifecycle tests use a fake CLI; they never start a daemon or workload."""
import copy
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from piengine import container_runtime as runtime
from piengine.sandbox import ProcessResult


IMAGE = "sha256:" + "a" * 64
CID = "b" * 64


def ok(value=""):
    return ProcessResult(value if isinstance(value, str) else json.dumps(value), "", 0, None)


def error(message="fixture failure", *, timeout=False, stdout=""):
    return ProcessResult(stdout, message, -9 if timeout else 1,
                         "timeout" if timeout else "process exited with code 1")


def policy(session):
    return {
        "Id": CID, "Name": "/" + session._name, "Image": IMAGE,
        "Config": {"Image": IMAGE, "User": runtime.USER, "WorkingDir": "/workspace",
                   "Entrypoint": ["/usr/bin/env"], "Cmd": runtime.WORKLOAD,
                   "Tty": False, "OpenStdin": False, "Volumes": None,
                   "Healthcheck": {"Test": ["NONE"]},
                   "Labels": {runtime.OWNER_LABEL: runtime.OWNER,
                              runtime.RUN_LABEL: session._nonce}},
        "HostConfig": {"ReadonlyRootfs": True, "Privileged": False,
                       "NetworkMode": "none", "IpcMode": "private", "CgroupnsMode": "private",
                       "NanoCpus": 1000000000, "Memory": runtime.MEMORY,
                       "MemorySwap": runtime.MEMORY, "PidsLimit": runtime.PIDS,
                       "Init": True, "ShmSize": 8 * 1024 * 1024,
                       "Tmpfs": copy.deepcopy(runtime.TMPFS),
                       "RestartPolicy": {"Name": "no", "MaximumRetryCount": 0},
                       "LogConfig": {"Type": "none", "Config": {}},
                       "PublishAllPorts": False, "OomKillDisable": False,
                       "CapDrop": ["ALL"],
                       "SecurityOpt": ["no-new-privileges=true", "seccomp=builtin"],
                       "Ulimits": [{"Name": "core", "Soft": 0, "Hard": 0},
                                   {"Name": "nofile", "Soft": 256, "Hard": 256}]},
        "Mounts": [], "NetworkSettings": {"Networks": {"none": {}}},
        "State": {"Running": False},
    }


class FakeDocker:
    def __init__(self, session):
        self.session = session
        self.calls = []
        self.exists = False
        self.created = policy(session)
        self.info = {"OSType": "linux", "CgroupVersion": "2", "MemoryLimit": True,
                     "SwapLimit": True, "CpuCfsPeriod": True, "CpuCfsQuota": True,
                     "PidsLimit": True, "SecurityOptions": ["name=seccomp,profile=builtin"],
                     "ServerVersion": "synthetic", "Architecture": "aarch64"}
        self.image = {"Id": IMAGE, "Os": "linux", "Architecture": "arm64", "Config": {
            "Volumes": None, "Env": ["GPG_KEY=public-image-signing-key"]}}
        self.create_result = ok(CID + "\n")
        self.remove_result = ok(CID)
        self.remove_effective = True
        self.inspect_unavailable = False

    def __call__(self, args, **kwargs):
        self.calls.append((args, kwargs))
        if args[0] == "info":
            return ok(self.info)
        if args[:2] == ["image", "inspect"]:
            return ok([self.image])
        if args[0] == "create":
            self.exists = True
            return self.create_result
        if args[0] == "inspect":
            if self.inspect_unavailable:
                return error("Cannot connect to the Docker daemon")
            if not self.exists:
                return error("Error: No such object: " + args[-1], stdout="[]\n")
            return ok([self.created])
        if args[0] == "start":
            self.created["State"]["Running"] = True
            return ok(CID)
        if args[0] == "rm":
            if self.remove_effective:
                self.exists = False
            return self.remove_result
        raise AssertionError(args)


class SessionTests(unittest.TestCase):
    def make_session(self):
        self.enterContext(patch.object(runtime, "_local_socket", return_value="/fake/docker.sock"))
        self.enterContext(patch.object(runtime.sandbox, "resolve_command", return_value=["/fake/docker"]))
        session = runtime.DockerSession(IMAGE)
        fake = FakeDocker(session)
        self.enterContext(patch.object(session, "_invoke", side_effect=fake))
        self.addCleanup(session._temporary.cleanup)
        return session, fake

    def test_create_inspect_start_exec_and_owned_cleanup(self):
        session, fake = self.make_session()
        with session:
            self.assertTrue(session.report()["policy_verified"])
            self.assertTrue(fake.created["State"]["Running"])
            cmd = session.exec_command(["/usr/local/bin/codex", "app-server"])
            self.assertEqual(cmd[-2:], ["/usr/local/bin/codex", "app-server"])
            self.assertIn(CID, cmd)
            self.assertIn("--interactive", cmd)
            self.assertEqual(cmd[cmd.index("/usr/bin/env") + 1], "-i")
        report = session.report()
        self.assertTrue(report["cleanup_verified"])
        self.assertEqual(report["container_id"], CID)
        self.assertFalse(fake.exists)
        self.assertFalse(Path(session.cwd).exists())
        actions = [args[0] for args, _ in fake.calls]
        self.assertEqual(actions, ["info", "image", "create", "inspect", "start", "inspect",
                                   "inspect", "rm", "inspect"])
        self.assertTrue(session.close())
        self.assertEqual(len(fake.calls), len(actions))

    def test_private_client_config_and_environment_ignore_host_credentials(self):
        with patch.dict(os.environ, {"OPENAI_API_KEY": "fixture-secret", "DOCKER_HOST": "tcp://remote:1",
                                     "DOCKER_CONTEXT": "foreign", "HTTP_PROXY": "fixture-proxy"}):
            session, _ = self.make_session()
        self.assertNotIn("fixture-secret", repr(session.env))
        self.assertFalse(any(name in session.env for name in
                             ("OPENAI_API_KEY", "DOCKER_HOST", "DOCKER_CONTEXT", "HTTP_PROXY")))
        self.assertEqual(json.loads((session._config / "config.json").read_text()), {})
        self.assertEqual((session._config / "config.json").stat().st_mode & 0o777, 0o600)
        self.assertIn("unix:///fake/docker.sock", session._base)
        session.close()

    def test_immutable_image_required_before_any_docker_call(self):
        for value in ("python:latest", "sha256:" + "a" * 63, "-a", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                runtime.DockerSession(value)

    def test_daemon_limits_and_image_volumes_fail_before_create(self):
        for field in ("MemoryLimit", "SwapLimit", "CpuCfsPeriod", "CpuCfsQuota", "PidsLimit"):
            with self.subTest(field=field):
                session, fake = self.make_session()
                fake.info[field] = False
                with self.assertRaises(runtime.ContainerRuntimeError):
                    session.create()
                self.assertNotIn("create", [args[0] for args, _ in fake.calls])
        for config in ({"Volumes": {"/host-data": {}}},
                       {"Healthcheck": {"Test": ["CMD", "unexpected"]}}):
            with self.subTest(config=config):
                session, fake = self.make_session()
                fake.image["Config"].update(config)
                with self.assertRaises(runtime.ContainerRuntimeError):
                    session.create()
                self.assertNotIn("create", [args[0] for args, _ in fake.calls])

    def test_policy_drift_never_starts_and_removes_only_owned_container(self):
        changes = [("ReadonlyRootfs", False), ("Privileged", True), ("NetworkMode", "host"),
                   ("MemorySwap", -1), ("PidsLimit", 0), ("NanoCpus", 0),
                   ("Binds", ["/host:/host"]), ("CapAdd", ["SYS_ADMIN"]),
                   ("SecurityOpt", ["seccomp=unconfined"]), ("PidMode", "host"),
                   ("DeviceRequests", [{"Count": -1}]), ("ExtraHosts", ["host:1.2.3.4"]),
                   ("Init", False), ("Tmpfs", {}), ("Ulimits", [])]
        for key, value in changes:
            with self.subTest(key=key):
                session, fake = self.make_session()
                fake.created["HostConfig"][key] = value
                with self.assertRaises(runtime.ContainerRuntimeError):
                    session.create()
                self.assertNotIn("start", [args[0] for args, _ in fake.calls])
                self.assertIn(["rm", "--force", CID], [args for args, _ in fake.calls])
                self.assertTrue(session.report()["cleanup_verified"])
                self.assertFalse(session.report()["policy_verified"])

    def test_mounts_ports_and_command_drift_rejected(self):
        variations = (
            lambda v: v.update(Mounts=[{"Type": "bind", "Destination": "/workspace"}]),
            lambda v: v["NetworkSettings"]["Networks"]["none"].update(IPAddress="172.17.0.1"),
            lambda v: v["Config"].update(Entrypoint=["unexpected"]),
            lambda v: v["Config"].update(Cmd=["unexpected"]),
        )
        for mutate in variations:
            session, fake = self.make_session()
            mutate(fake.created)
            with self.assertRaises(runtime.ContainerRuntimeError):
                session.create()
            self.assertNotIn("start", [args[0] for args, _ in fake.calls])

    def test_ambiguous_create_reconciles_exact_random_name_then_owned_cid(self):
        for result in (error(timeout=True), ok("malformed id")):
            with self.subTest(result=result):
                session, fake = self.make_session()
                fake.create_result = result
                with self.assertRaises(runtime.ContainerRuntimeError):
                    session.create()
                self.assertTrue(session.report()["cleanup_verified"])
                inspections = [args[-1] for args, _ in fake.calls if args[0] == "inspect"]
                self.assertEqual(inspections, [session._name, CID])
                self.assertIn(["rm", "--force", CID], [args for args, _ in fake.calls])

    def test_wrong_owner_name_or_cid_is_never_removed(self):
        for change in ("label", "name", "id"):
            with self.subTest(change=change):
                session, fake = self.make_session()
                if change == "label":
                    fake.created["Config"]["Labels"][runtime.RUN_LABEL] = "someone-else"
                elif change == "name":
                    fake.created["Name"] = "/someone-else"
                else:
                    fake.created["Id"] = "c" * 64
                with self.assertRaises(runtime.ContainerRuntimeError):
                    session.create()
                self.assertNotIn("rm", [args[0] for args, _ in fake.calls])
                self.assertFalse(session.report()["cleanup_verified"])
                self.assertTrue(fake.exists)

    def test_create_timeout_before_daemon_completion_does_not_certify_absence(self):
        session, fake = self.make_session()
        identity = session.report()["recovery_identity"]
        self.assertEqual(identity, {"name": session._name, "labels": {
            runtime.OWNER_LABEL: runtime.OWNER, runtime.RUN_LABEL: session._nonce}})
        self.assertNotIn(session.cwd, json.dumps(identity))
        fake.create_result = error(timeout=True)
        def delayed_create(args, **kwargs):
            result = fake(args, **kwargs)
            if args[0] == "create":
                fake.exists = False
            return result
        with patch.object(session, "_invoke", side_effect=delayed_create):
            with self.assertRaises(runtime.ContainerRuntimeError):
                session.create()
            self.assertFalse(session.report()["cleanup_verified"])
            self.assertEqual(session.report()["state"], "cleanup_failed")
            self.assertIn("create_outcome_unresolved", session.report()["errors"])
            self.assertTrue(Path(session.cwd).exists())
            self.assertFalse(session.close())
            self.assertNotIn("rm", [args[0] for args, _ in fake.calls])
            # The daemon finishes the original request after the timeout and
            # two absent observations. A later retry must still remove it.
            fake.exists = True
            self.assertTrue(session.close())
            self.assertIn(["rm", "--force", CID], [args for args, _ in fake.calls])
            self.assertFalse(fake.exists)
            self.assertFalse(Path(session.cwd).exists())

    def test_acknowledged_created_id_missing_is_verified_absence(self):
        session, fake = self.make_session()
        def already_removed(args, **kwargs):
            result = fake(args, **kwargs)
            if args[0] == "create":
                fake.exists = False
            return result
        with patch.object(session, "_invoke", side_effect=already_removed):
            with self.assertRaises(runtime.ContainerRuntimeError):
                session.create()
        self.assertTrue(session.report()["cleanup_verified"])
        self.assertEqual(session.report()["container_id"], CID)

    def test_daemon_unavailable_is_not_container_absence(self):
        session, fake = self.make_session()
        session.create()
        fake.inspect_unavailable = True
        self.assertFalse(session.close())
        self.assertFalse(session.report()["cleanup_verified"])
        self.assertNotIn("rm", [args[0] for args, _ in fake.calls])
        fake.inspect_unavailable = False
        self.assertTrue(session.close())

    def test_remove_timeout_needs_verified_absence_and_can_be_retried(self):
        session, fake = self.make_session()
        session.create()
        fake.remove_result = error(timeout=True)
        fake.remove_effective = False
        self.assertFalse(session.close())
        self.assertFalse(session.report()["cleanup_verified"])
        fake.remove_effective = True
        self.assertTrue(session.close())

    def test_context_exception_still_cleans_container(self):
        session, fake = self.make_session()
        with self.assertRaisesRegex(ValueError, "fixture"):
            with session:
                raise ValueError("fixture")
        self.assertFalse(fake.exists)
        self.assertTrue(session.report()["cleanup_verified"])

    def test_interrupted_context_entry_still_cleans_owned_container(self):
        session, fake = self.make_session()
        with patch.object(session, "_verify_policy", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            session.create()
        self.assertFalse(fake.exists)
        self.assertTrue(session.report()["cleanup_verified"])

    def test_run_passes_safe_env_deadline_and_limit_to_bounded_process_reader(self):
        session, _ = self.make_session()
        with session, patch.object(runtime.sandbox, "run_process", return_value=ok("observed")) as run:
            result = session.run(["/usr/local/bin/python3", "-I", "-S", "-c", "pass"],
                                 timeout=2, max_output=1024)
            self.assertEqual(result.stdout, "observed")
            self.assertEqual(run.call_args.kwargs,
                             {"cwd": session.cwd, "env": session.env, "timeout": 2, "max_output": 1024})
            for argv in ([], ["python3"], ["/bin/sh", "\0"]):
                with self.assertRaises(ValueError):
                    session.exec_command(argv)
            with self.assertRaises(ValueError):
                session.run(["/bin/true"], timeout=float("nan"))
        with self.assertRaises(runtime.ContainerRuntimeError):
            session.exec_command(["/bin/true"])

    def test_report_does_not_expose_host_path_config_or_mutable_internal_state(self):
        session, _ = self.make_session()
        with session:
            report = session.report()
            self.assertNotIn(session.cwd, repr(report))
            self.assertNotIn(session.socket_path, repr(report))
            report["errors"].append("tampered")
            self.assertNotIn("tampered", session.report()["errors"])


class SocketAndJsonTests(unittest.TestCase):
    def test_only_real_local_unix_socket_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            regular = Path(directory) / "file"
            regular.write_text("fixture")
            with self.assertRaises(runtime.ContainerRuntimeError):
                runtime._local_socket(regular)
            for value in ("tcp://remote:1234", "unix:///tmp/path", "relative/path"):
                with self.assertRaises(ValueError):
                    runtime._local_socket(value)
            path = str(Path(directory) / "socket")
            with socket.socket(socket.AF_UNIX) as sock:
                sock.bind(path)
                self.assertEqual(runtime._local_socket(path), str(Path(path).resolve()))

    def test_duplicate_invalid_and_nonobject_json_rejected(self):
        for value in ('{"x":1,"x":2}', '{"x":NaN}', "null", "[]", "wrong"):
            with self.subTest(value=value), self.assertRaises(runtime.ContainerRuntimeError):
                runtime._json_object(value)


if __name__ == "__main__":
    unittest.main()
