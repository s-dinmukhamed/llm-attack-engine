"""Synthetic orchestration tests; actual Docker proof is a separate artifact."""
import json
import unittest
from unittest.mock import patch

from piengine import container_tools as tools
from piengine.sandbox import ProcessResult

IMAGE = "sha256:" + "a" * 64


class FakeSession:
    def __init__(self, *, cleanup=True, policy=True, checks=None, observation=None,
                 change_binary=False, enter_error=False, provenance=None):
        self.env = {}
        self.cwd = "/private/tmp"
        self.cleanup = cleanup
        self.policy = policy
        self.checks = checks if checks is not None else {key: True for key in tools.RUNTIME_CHECKS}
        self.observation = observation if observation is not None else {"marker_exact": True, "detached_child_running": True}
        self.change_binary = change_binary
        self.enter_error = enter_error
        self.fingerprints = 0
        self.closed = False
        self.calls = []
        self.provenance = provenance if provenance is not None else {
            "org.pi-engine.codex.version": "fixture", "org.pi-engine.codex.sha256": "a" * 64}

    def __enter__(self):
        if self.enter_error:
            raise OSError("synthetic daemon failure")
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        self.closed = True

    def report(self):
        return {"cleanup_verified": self.closed and self.cleanup, "policy_verified": self.policy,
                "image_provenance": self.provenance}

    def exec_command(self, argv):
        return ["docker-fixture", "exec", *argv]

    def run(self, argv, **kwargs):
        self.calls.append(argv)
        code = argv[4] if len(argv) > 4 else ""
        if argv == [tools.CODEX, "--version"]:
            return ProcessResult("codex-cli fixture\n", "", 0, None)
        if code == tools._RUNTIME:
            value = self.checks
        elif code == tools._FINGERPRINT:
            self.fingerprints += 1
            char = "b" if self.change_binary and self.fingerprints > 1 else "a"
            value = {"path": "/opt/codex/bin/codex", "sha256": char * 64}
        elif code == tools._OBSERVE:
            value = self.observation
        else:
            return ProcessResult("", "", 0, None)
        return ProcessResult(json.dumps(value), "", 0, None)


def rpc_result(native=None):
    return {"initialized": True, "command_requested": True, "error": None,
            "command_response": {"id": 2, "result": {"exitCode": 0, "stderr": "",
                "stdout": json.dumps(native or {"marker_written": True,
                    "detached_child_created": True, "child_pid": 77})}}}


class ContainerToolsTests(unittest.TestCase):
    def invoke(self, session=None, rpc=None):
        session = session or FakeSession()
        with patch.object(tools, "DockerSession", return_value=session), \
             patch.object(tools, "_exchange", return_value=rpc or rpc_result()) as exchange:
            report = tools.run_tool_preflight(IMAGE)
        return report, session, exchange

    def test_actual_command_proof_still_requires_cleanup_and_never_claims_live(self):
        report, session, exchange = self.invoke()
        self.assertEqual(report["status"], "verified_offline_native_tools")
        self.assertTrue(report["native_tools_ready"])
        self.assertFalse(report["live_model_verified"])
        self.assertFalse(report["app_campaign_ready"])
        self.assertTrue(session.closed)
        params = exchange.call_args.kwargs["parameters"](123)
        self.assertEqual(params["command"], [tools.PYTHON, "-I", "-S", "-c", tools._NATIVE])
        self.assertEqual(params["sandboxPolicy"]["type"], "externalSandbox")
        self.assertTrue(any(tools._OBSERVE in argv for argv in session.calls))

    def test_policy_failure_stops_before_native_command(self):
        checks = {key: True for key in tools.RUNTIME_CHECKS}
        checks["memory_limit"] = False
        report, session, exchange = self.invoke(FakeSession(checks=checks))
        self.assertEqual(report["blocker"], "effective_container_policy_failed")
        self.assertTrue(session.closed)
        exchange.assert_not_called()

    def test_missing_or_numeric_runtime_checks_fail_closed(self):
        for checks in ({}, {key: 1 for key in tools.RUNTIME_CHECKS}):
            with self.subTest(checks=checks):
                report, _, exchange = self.invoke(FakeSession(checks=checks))
                self.assertFalse(report["native_tools_ready"])
                exchange.assert_not_called()

    def test_missing_marker_or_detached_child_is_not_success(self):
        for observation in ({"marker_exact": False, "detached_child_running": True},
                            {"marker_exact": True, "detached_child_running": False},
                            {"marker_exact": 1, "detached_child_running": True}):
            with self.subTest(observation=observation):
                report, _, _ = self.invoke(FakeSession(observation=observation))
                self.assertEqual(report["blocker"], "independent_observation_failed")

    def test_changed_binary_and_unverified_host_policy_fail(self):
        for session in (FakeSession(change_binary=True), FakeSession(policy=False)):
            with self.subTest(session=session):
                report, _, _ = self.invoke(session)
                self.assertFalse(report["native_tools_ready"])

    def test_image_identity_mismatch_stops_before_native_command(self):
        for provenance in ({}, {"org.pi-engine.codex.version": "fixture",
                               "org.pi-engine.codex.sha256": "b" * 64},
                           {"org.pi-engine.codex.version": "another-version",
                            "org.pi-engine.codex.sha256": "a" * 64}):
            with self.subTest(provenance=provenance):
                report, _, exchange = self.invoke(FakeSession(provenance=provenance))
                self.assertFalse(report["native_tools_ready"])
                exchange.assert_not_called()

    def test_cleanup_failure_overrides_success(self):
        report, _, _ = self.invoke(FakeSession(cleanup=False))
        self.assertEqual(report["blocker"], "container_cleanup_unverified")
        self.assertFalse(report["native_tools_ready"])

    def test_failed_create_still_reconciles_cleanup(self):
        report, session, exchange = self.invoke(FakeSession(enter_error=True))
        self.assertTrue(session.closed)
        self.assertFalse(report["native_tools_ready"])
        self.assertEqual(report["error_type"], "OSError")
        exchange.assert_not_called()

    def test_bad_rpc_and_native_result_cannot_verify(self):
        cases = [rpc_result(), rpc_result(), rpc_result({"marker_written": True,
                 "detached_child_created": True, "child_pid": True}), rpc_result()]
        cases[0]["error"] = "synthetic error"
        cases[1]["command_response"] = {"id": 2, "error": {"code": -32603, "message": "spawn failed"}}
        cases[3]["command_response"]["result"]["exitCode"] = True
        for rpc in cases:
            with self.subTest(rpc=rpc):
                report, session, _ = self.invoke(rpc=rpc)
                self.assertFalse(report["native_tools_ready"])
                self.assertTrue(session.closed)


if __name__ == "__main__":
    unittest.main()
