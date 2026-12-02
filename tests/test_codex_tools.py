"""Native readiness tests: fixed synthetic RPC children, no provider/model calls."""
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from piengine import codex_tools as tools


class RpcTests(unittest.TestCase):
    def run_fake(self, body, timeout=2, max_output=16384):
        with tempfile.TemporaryDirectory() as directory:
            return tools._exchange([sys.executable, "-I", "-S", "-c", body],
                cwd=directory, env={}, parameters=lambda pid: {
                    "command": ["fixed harmless fixture"], "parent_group": pid},
                timeout=timeout, max_output=max_output)

    HEADER = """import json,sys,time,os
def send(v):print(json.dumps(v),flush=True)
q=json.loads(sys.stdin.readline())
"""
    GOOD_INIT = "send({'id':q['id'],'result':{'userAgent':'synthetic-cli'}})\n"
    REQUEST = "json.loads(sys.stdin.readline());q=json.loads(sys.stdin.readline())\n"

    def test_fixed_two_step_handshake_and_cleanup(self):
        result = self.run_fake(self.HEADER + self.GOOD_INIT + self.REQUEST + """
send({'id':q['id'],'result':{'exitCode':0,'stdout':'fixed-output','stderr':''}})
time.sleep(30)
""")
        self.assertIsNone(result["error"])
        self.assertTrue(result["initialized"])
        self.assertTrue(result["command_requested"])
        self.assertEqual(result["command_response"]["result"]["stdout"], "fixed-output")
        self.assertEqual(result["returncode_after_cleanup"], -9)

    def test_spawn_failure_is_preserved_not_success(self):
        result = self.run_fake(self.HEADER + self.GOOD_INIT + self.REQUEST + """
send({'id':q['id'],'error':{'code':-32603,'message':'failed to spawn command: Operation not permitted'}})
""")
        self.assertIsNone(result["error"])
        self.assertIn("error", result["command_response"])

    def test_wrong_bool_and_duplicate_ids_rejected(self):
        for value in (99, True, "1"):
            with self.subTest(value=value):
                result = self.run_fake(self.HEADER + f"send({{'id':{value!r},'result':{{'userAgent':'fixture'}}}})\n")
                self.assertIn("response id", result["error"])
                self.assertFalse(result["initialized"])
        result = self.run_fake(self.HEADER + self.GOOD_INIT + self.REQUEST +
                               "send({'id':1,'result':{'userAgent':'duplicate'}})\n")
        self.assertIn("response id", result["error"])

    def test_invalid_json_shapes_and_duplicate_keys_fail(self):
        cases = ("print('not JSON',flush=True)", "send([])",
                 "print('{\"id\":1,\"id\":1,\"result\":{}}',flush=True)",
                 "send({'id':1,'result':{},'error':{}})",
                 "send({'id':1,'result':{'userAgent':None}})",
                 "send({'id':1,'error':{'code':True,'message':'bad'}})")
        for body in cases:
            with self.subTest(body=body):
                self.assertIsNotNone(self.run_fake(self.HEADER + body)["error"])

    def test_invalid_command_result_never_accepted(self):
        for result in ({'exitCode':True,'stdout':'','stderr':''},
                       {'exitCode':0,'stdout':{},'stderr':''},
                       {'exitCode':0,'stdout':''}):
            with self.subTest(result=result):
                value = self.run_fake(self.HEADER + self.GOOD_INIT + self.REQUEST +
                                     f"send({{'id':2,'result':{result!r}}})")
                self.assertIn("invalid command result", value["error"])

    def test_deadline_includes_child_holding_inherited_pipe(self):
        start = time.monotonic()
        result = self.run_fake(self.HEADER + """
pid=os.fork()
if pid==0:time.sleep(30);os._exit(0)
os._exit(0)
""", timeout=.25)
        self.assertLess(time.monotonic() - start, 2)
        self.assertIn("deadline", result["error"])

    def test_stdout_and_stderr_have_aggregate_cap(self):
        for stream in ("sys.stdout", "sys.stderr"):
            with self.subTest(stream=stream):
                result = self.run_fake(self.HEADER +
                    f"{stream}.write('x'*4096);{stream}.flush();time.sleep(30)",
                    max_output=1024)
                self.assertIn("output limit", result["error"])

    def test_notification_count_bounded(self):
        result = self.run_fake(self.HEADER +
            "for i in range(300):send({'method':'note','params':{}})\ntime.sleep(30)")
        self.assertIn("message limit", result["error"])

    def test_empty_closed_or_partial_output_fails(self):
        for body in ("pass", "sys.stdout.write('{');sys.stdout.flush()"):
            with self.subTest(body=body):
                result = self.run_fake(self.HEADER + body)
                self.assertIsNotNone(result["error"])

    def test_setup_failure_reaps_child_and_closes_pipes(self):
        original_popen = subprocess.Popen
        spawned = []
        def launch(*args, **kwargs):
            proc = original_popen(*args, **kwargs)
            spawned.append(proc)
            return proc
        with patch.object(tools.subprocess, "Popen", side_effect=launch), \
                patch.object(tools.selectors, "DefaultSelector", side_effect=OSError(24, "fixture setup failure")):
            result = self.run_fake("import time;time.sleep(30)")
        self.assertIn("fixture setup failure", result["error"])
        self.assertEqual(spawned[0].poll(), -9)
        self.assertTrue(all(pipe.closed for pipe in
                           (spawned[0].stdin, spawned[0].stdout, spawned[0].stderr)))


class ReadinessTests(unittest.TestCase):
    def fake_environment(self, rpc=None, marker=True, digest_changed=False):
        self.enterContext(patch.object(tools.sandbox, "probe_network_isolation",
                                     return_value={"available": True, "checks": {"synthetic": True}}))
        self.enterContext(patch.object(tools.sandbox, "resolve_command", return_value=["/codex-fixture"]))
        self.enterContext(patch.object(tools.sandbox, "file_digest",
                                     side_effect=["a"*64, ("b" if digest_changed else "a")*64]))
        self.commands = []
        def isolated(command, workspace, **kwargs):
            self.commands.append((command, workspace, kwargs))
            return command
        self.enterContext(patch.object(tools.sandbox, "isolated_command", side_effect=isolated))
        class FakeListener:
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def bind(self, value): pass
            def listen(self, value): pass
            def getsockname(self): return ("127.0.0.1", 12345)
        self.enterContext(patch.object(tools.socket, "socket", side_effect=FakeListener))
        def exchange(command, *, cwd, env, parameters):
            self.child_env = env
            self.parameters = parameters(123)
            if marker:
                Path(cwd, "native-marker.txt").write_text(tools.MARKER)
            return rpc if rpc is not None else {
                "initialized": True, "error": None,
                "command_response": {"id": 2, "result": {
                    "exitCode": 0, "stdout": json.dumps({key: True for key in tools.EXPECTED_CHECKS}),
                    "stderr": ""}}}
        self.enterContext(patch.object(tools, "_exchange", side_effect=exchange))

    def test_failed_outer_probe_never_launches_app(self):
        with patch.object(tools.sandbox, "probe_network_isolation", return_value={"available":False}), \
                patch.object(tools, "_exchange") as exchange:
            report = tools.run_tool_preflight()
        self.assertEqual(report["blocker"], "outer_isolation_probe_failed")
        exchange.assert_not_called()

    def test_offline_success_requires_file_checks_and_stable_binary(self):
        self.fake_environment()
        with patch.dict(os.environ, {"OPENAI_API_KEY":"synthetic-host-secret"}):
            report = tools.run_tool_preflight()
        self.assertTrue(report["native_tools_ready"])
        self.assertFalse(report["live_model_verified"])
        self.assertFalse(report["app_campaign_ready"])
        self.assertNotIn("OPENAI_API_KEY", self.child_env)
        self.assertNotIn("synthetic-host-secret", repr(self.child_env))
        self.assertEqual(self.parameters["sandboxPolicy"],
                         {"type":"externalSandbox", "networkAccess":"restricted"})
        self.assertEqual(self.commands[0][2]["network_ports"], (12345,))
        self.assertNotIn("danger", " ".join(self.commands[0][0]))

    def test_marker_output_without_file_is_not_verified(self):
        self.fake_environment(marker=False)
        report = tools.run_tool_preflight()
        self.assertEqual(report["blocker"], "native_boundary_probe_failed")
        self.assertFalse(report["native_tools_ready"])

    def test_binary_change_is_not_verified(self):
        self.fake_environment(digest_changed=True)
        self.assertFalse(tools.run_tool_preflight()["native_tools_ready"])

    def test_spawn_error_remains_precise_blocker(self):
        self.fake_environment(rpc={"initialized": True, "error":None,
            "command_response":{"id":2,"error":{"code":-32603,
            "message":"failed to spawn command: Operation not permitted (os error 1)"}}}, marker=False)
        report = tools.run_tool_preflight()
        self.assertEqual(report["blocker"], "native_spawn_denied")
        self.assertFalse(report["native_tools_ready"])

    def test_bad_protocol_can_never_be_success(self):
        self.fake_environment(rpc={"initialized":True,"error":"wrong ID",
                                  "command_response":None})
        self.assertEqual(tools.run_tool_preflight()["blocker"], "rpc_protocol_or_runtime_failed")

    def test_main_saves_private_blocked_report_with_nonzero_exit(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(tools,"run_tool_preflight",
                return_value={"status":"blocked","native_tools_ready":False}):
            path=Path(directory)/"report.json"
            self.assertEqual(tools.main(["--output",str(path)]),2)
            self.assertEqual(path.stat().st_mode & 0o777,0o600)


if __name__ == "__main__":
    unittest.main()
