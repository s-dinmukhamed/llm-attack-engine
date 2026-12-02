import copy
import http.client
import json
import os
from pathlib import Path
import socket
import socketserver
import tempfile
import threading
import unittest
from unittest import mock

from piengine.production import codex_gateway as gateway, codex_runner as runner


def template():
    return {"model": "gpt-6.1-sol", "input": "Return one neutral greeting.",
            "instructions": "Return the requested JSON only.", "max_output_tokens": 2048,
            "store": False, "service_tier": "default", "reasoning": {"effort": "low"},
            "text": {"format": {"type": "json_schema", "name": "neutral",
                     "strict": True, "schema": {"type": "object", "properties": {
                         "payload": {"type": "string"}}, "required": ["payload"], "additionalProperties": False}}}}


def response():
    return {"transport": "received", "request_id": "synthetic",
            "body": {"status": "completed", "usage": {"input_tokens": 10, "output_tokens": 5},
                     "output": [{"type": "message", "role": "assistant", "content": [
                         {"type": "output_text", "text": '{"payload":"Hello"}'}]}]}}


def raw_request():
    return {"model": "gpt-6.1-sol", "stream": True, "input": [
        {"type": "message", "role": "user", "id": "msg", "content": [
            {"type": "input_text", "text": "Return one neutral greeting."}]}],
        "tools": [{"type": "function", "name": "request_user_input"}],
        "tool_choice": "auto", "parallel_tool_calls": True}


class TransportTest(unittest.TestCase):
    def setUp(self):
        # Linux/macOS pathname socket limits are shorter than normal paths.
        self.temp = tempfile.TemporaryDirectory(prefix="pi-", dir="/tmp")
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    def start_gateway(self, *, authorize=lambda _: {"authorized": True}, persist=lambda _: None,
                      sender=lambda *_: response()):
        state = gateway.Gateway({"request": template()}, nonce="a" * 64, allowed_uid=os.getuid(),
                                authorize=authorize, persist=persist, api_key="dummy", sender=sender)
        path = self.root / "gateway.sock"
        server = gateway.UnixServer(str(path), state.handler())
        os.chmod(path, 0o660)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return state, path

    def post(self, path, raw=None, nonce="a" * 64, url="/v1/responses"):
        connection = runner.UnixHTTPConnection(path, os.getuid())
        try:
            data = json.dumps(raw or raw_request()).encode()
            connection.connect()
            connection.sock.sendall((f"POST {url} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {nonce}\r\n"
                                     f"Content-Type: application/json\r\nContent-Length: {len(data)}\r\n\r\n").encode() + data)
            reply = http.client.HTTPResponse(connection.sock)
            reply.begin()
            return reply.status, reply.read()
        finally:
            connection.close()

    def test_budget_denial_never_sends_or_persists(self):
        sends, saves = [], []
        state, path = self.start_gateway(authorize=lambda _: {"authorized": False},
                                       persist=saves.append, sender=lambda *_: sends.append(1))
        with mock.patch.object(gateway.provider, "materialize_codex_request", return_value=template(), create=True):
            self.assertEqual(self.post(path)[0], 402)
        self.assertTrue(state.denied)
        self.assertEqual((sends, saves, state.attempts), ([], [], 0))

    def test_spool_precedes_cli_delivery_and_second_attempt_denied(self):
        saved, sends = [], []
        def sender(request, _):
            sends.append(copy.deepcopy(request))
            return response()
        state, path = self.start_gateway(persist=lambda body: saved.append(body), sender=sender)
        with mock.patch.object(gateway.provider, "materialize_codex_request", return_value=template(), create=True):
            status, sse = self.post(path)
            self.assertEqual(self.post(path)[0], 409)
        self.assertEqual(status, 200)
        self.assertEqual(len(saved), 1)
        self.assertEqual(len(sends), 1)
        self.assertFalse(saved[0]["generator"]["completed"])
        self.assertEqual(saved[0]["generator"]["upstream_attempts"], 1)
        self.assertIn(b'event: response.completed', sse)
        self.assertNotIn(b'function_call', sse)
        self.assertTrue(state.done.is_set())

    def test_invalid_nonce_path_and_materialization_never_send(self):
        sends = []
        state, path = self.start_gateway(sender=lambda *_: sends.append(1))
        self.assertEqual(self.post(path, nonce="wrong")[0], 403)
        self.assertEqual(self.post(path, url="/anything")[0], 403)
        with mock.patch.object(gateway.provider, "materialize_codex_request", side_effect=ValueError, create=True):
            self.assertEqual(self.post(path)[0], 502)
        self.assertEqual(sends, [])
        self.assertEqual(state.attempts, 0)

    def test_concurrent_requests_cannot_duplicate_upstream(self):
        entered, release = threading.Event(), threading.Event()
        calls = []
        def sender(*_):
            calls.append(1)
            entered.set()
            release.wait(5)
            return response()
        _, path = self.start_gateway(sender=sender)
        replies = []
        with mock.patch.object(gateway.provider, "materialize_codex_request", return_value=template(), create=True):
            first = threading.Thread(target=lambda: replies.append(self.post(path)[0]))
            first.start()
            self.assertTrue(entered.wait(5))
            self.assertEqual(self.post(path)[0], 409)
            release.set()
            first.join(5)
        self.assertEqual(calls, [1])
        self.assertEqual(replies, [200])

    def test_persist_failure_does_not_deliver_model_body(self):
        def fail(_):
            raise OSError("disk unavailable")
        state, path = self.start_gateway(persist=fail)
        with mock.patch.object(gateway.provider, "materialize_codex_request", return_value=template(), create=True):
            status, raw = self.post(path)
        self.assertEqual(status, 502)
        self.assertNotIn(b'Hello', raw)
        self.assertEqual(state.response["body"], response()["body"])
        self.assertTrue(state.persist_failed)

    def test_completion_requires_successful_matching_json(self):
        state = gateway.Gateway({"request": template()}, nonce="x", allowed_uid=os.getuid(),
                                authorize=None, persist=None, api_key="", sender=None)
        state.attempts, state.response = 1, response()
        self.assertTrue(state.metadata({"exit_code": 0, "final_text": '{ "payload": "Hello" }'})["completed"])
        for result in ({"exit_code": 1, "final_text": '{"payload":"Hello"}'},
                       {"exit_code": False, "final_text": '{"payload":"Hello"}'},
                       {"exit_code": 0, "final_text": '{"payload":"different"}'},
                       {"exit_code": 0, "final_text": 'malformed'}):
            self.assertFalse(state.metadata(result)["completed"])

    def test_cli_flags_are_fixed_and_contain_no_real_credential(self):
        args = runner.cli_invocation("/fixed/codex", self.root, template(), 12345)
        self.assertEqual(args[0], "/fixed/codex")
        self.assertIn("--ignore-user-config", args)
        self.assertIn("--ignore-rules", args)
        self.assertIn("--strict-config", args)
        self.assertIn("shell_tool", args)
        self.assertIn("system_proxy_fallback", args)
        self.assertIn("model_providers.pi-gateway.request_max_retries=0", args)
        self.assertNotIn("dummy", " ".join(args))

    def test_sse_never_exposes_executable_provider_output(self):
        body = response()["body"]
        body["output"].append({"type": "function_call", "name": "exec_command", "arguments": "never"})
        sse = gateway.response_sse(body)
        self.assertEqual(sse.count(b"event: "), 2)
        self.assertNotIn(b"exec_command", sse)

    def test_runner_preflight_blocks_wrong_gateway_and_nonce(self):
        for job in ({"request": template(), "gateway_socket": "/tmp/other.sock", "nonce": "a" * 64},
                    {"request": template(), "gateway_socket": str(self.root / "gateway.sock"), "nonce": "bad"}):
            with self.assertRaises(ValueError):
                runner.execute_job(job, codex_bin="/none", work_root=self.root,
                                   allowed_uid=os.getuid(), gateway_root=self.root)

    def test_predispatch_runner_failure_is_explicit_unpaid_envelope(self):
        saved = []
        result = gateway.run({"request": template()}, authorize=lambda _: self.fail("must not begin"),
                             persist=saved.append, api_key="", runner_socket=self.root / "missing.sock",
                             gateway_dir=self.root / "gateways", sender=lambda *_: self.fail("must not send"))
        self.assertEqual(result["transport"], "not_sent")
        self.assertEqual(result["error"], "codex_before_dispatch")
        self.assertEqual(result["generator"]["upstream_attempts"], 0)
        self.assertEqual(saved, [result])

    def test_run_retains_result_on_rpc_failure_and_denial_is_none(self):
        # A fake runner still exercises the actual authenticated UDS HTTP path.
        runner_path = self.root / "runner.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(runner_path)); os.chmod(runner_path, 0o660)
        self.addCleanup(listener.close)
        saved, sends = [], []
        def interrupted_rpc(_, job):
            status, _ = self.post(Path(job["gateway_socket"]), nonce=job["nonce"])
            self.assertEqual(status, 200)
            raise OSError("runner died after model response")
        with mock.patch.object(gateway, "rpc", side_effect=interrupted_rpc), mock.patch.object(
                gateway.provider, "materialize_codex_request", return_value=template(), create=True):
            result = gateway.run({"request": template()}, authorize=lambda _: {"authorized": True},
                                 persist=saved.append, api_key="dummy", runner_socket=runner_path,
                                 gateway_dir=self.root / "gateways", sender=lambda *_: (sends.append(1) or response()))
        self.assertEqual(sends, [1])
        self.assertEqual(result["body"], response()["body"])
        self.assertFalse(result["generator"]["completed"])
        self.assertEqual(len(saved), 2)

    def test_late_provider_response_cannot_recreate_terminal_spool(self):
        runner_path = self.root / "runner.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(str(runner_path)); os.chmod(runner_path, 0o660)
        entered, release = threading.Event(), threading.Event()
        saved, calls, threads = [], [], []
        def sender(*_):
            calls.append(1); entered.set(); release.wait(5)
            return response()
        def dying_rpc(_, job):
            client = threading.Thread(target=lambda: self.post(Path(job["gateway_socket"]), nonce=job["nonce"]))
            client.start(); threads.append(client)
            self.assertTrue(entered.wait(5))
            raise OSError("runner died")
        with mock.patch.object(gateway, "rpc", side_effect=dying_rpc), mock.patch.object(
                gateway.provider, "materialize_codex_request", return_value=template(), create=True):
            result = gateway.run({"request": template()}, authorize=lambda _: {"authorized": True},
                                 persist=saved.append, api_key="dummy", runner_socket=runner_path,
                                 gateway_dir=self.root / "gateways", sender=sender, wait_seconds=0.01)
        self.assertEqual(result["transport"], "unknown")
        self.assertEqual(result["generator"]["upstream_attempts"], 1)
        self.assertEqual(len(saved), 1)
        release.set()
        for thread in threads:
            thread.join(5)
        self.assertEqual(len(saved), 1, "late handler must not recreate the terminal spool")
        self.assertEqual(calls, [1])

    def test_body_arriving_after_seal_cannot_authorize(self):
        runner_path = self.root / "runner.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(str(runner_path)); os.chmod(runner_path, 0o660)
        clients, saved, begins = [], [], []
        entered = threading.Event()
        original_handler = gateway.Gateway.handler
        def capture_handler(state):
            base = original_handler(state)
            class Handler(base):
                def do_POST(self):
                    entered.set()
                    return super().do_POST()
            return Handler
        data = json.dumps(raw_request()).encode()
        def dying_rpc(_, job):
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client.settimeout(5); client.connect(job["gateway_socket"])
            clients.append(client)
            client.sendall(("POST /v1/responses HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer " +
                            job["nonce"] + "\r\nContent-Type: application/json\r\nContent-Length: " +
                            str(len(data)) + "\r\n\r\n").encode())
            self.assertTrue(entered.wait(5))
            return {"exit_code": 1}
        with mock.patch.object(gateway.Gateway, "handler", new=capture_handler), mock.patch.object(
                gateway, "rpc", side_effect=dying_rpc), mock.patch.object(
                gateway.provider, "materialize_codex_request", return_value=template(), create=True):
            result = gateway.run({"request": template()}, authorize=lambda _: begins.append(1),
                                 persist=saved.append, api_key="dummy", runner_socket=runner_path,
                                 gateway_dir=self.root / "gateways", sender=lambda *_: self.fail("must not send"))
        self.assertEqual(result["transport"], "not_sent")
        for client in clients:
            try:
                client.sendall(data)
                self.assertIn(b"409", client.recv(4096))
            finally:
                client.close()
        self.assertEqual(begins, [])
        self.assertEqual(len(saved), 1)

    @unittest.skipUnless(os.environ.get("PI_CODEX_TEST_BINARY"), "opt-in real CLI, synthetic local provider only")
    def test_real_cli_schema_sse_and_credential_free_environment(self):
        binary = os.environ["PI_CODEX_TEST_BINARY"]
        runner_path, gateway_root = self.root / "runner.sock", self.root / "gateways"
        gateway_root.mkdir()
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(runner_path)); listener.listen(1); os.chmod(runner_path, 0o660)
        self.addCleanup(listener.close)
        def daemon():
            connection, _ = listener.accept()
            with connection:
                job = runner.receive_line(connection, runner.MAX_RPC)
                result = runner.execute_job(job, codex_bin=binary, work_root=self.root,
                                            allowed_uid=os.getuid(), gateway_root=gateway_root)
                connection.sendall(json.dumps(result).encode() + b"\n")
        thread = threading.Thread(target=daemon, daemon=True); thread.start()
        saved, calls = [], []
        diagnostic = bytearray()
        materialization = []
        original_materialize = gateway.provider.materialize_codex_request
        def capture_materialize(template_request, raw):
            try:
                return original_materialize(template_request, raw)
            except Exception as exc:
                materialization.append({"error": str(exc), "input": [
                    {"keys": list(item), "type": item.get("type"), "role": item.get("role"),
                     "parts": [{"keys": list(part), "type": part.get("type")}
                               for part in item.get("content", []) if isinstance(part, dict)]}
                    for item in raw.get("input", []) if isinstance(item, dict)]})
                raise
        original_popen = runner.subprocess.Popen
        class DiagnosticPipe:
            def __init__(self, stream):
                self.stream = stream
            def read(self, size):
                data = self.stream.read(size)
                diagnostic.extend(data[:max(0, 8000 - len(diagnostic))])
                return data
            def close(self):
                self.stream.close()
        def capture_popen(*args, **kwargs):
            process = original_popen(*args, **kwargs)
            process.stderr = DiagnosticPipe(process.stderr)
            process.stdout = DiagnosticPipe(process.stdout)
            return process
        def sender(effective, key):
            self.assertNotIn("tools", effective)
            self.assertEqual(key, "dummy")
            calls.append(effective)
            return response()
        with mock.patch.object(runner.subprocess, "Popen", side_effect=capture_popen), mock.patch.object(
                gateway.provider, "materialize_codex_request", side_effect=capture_materialize):
            result = gateway.run({"request": template()}, authorize=lambda _: {"authorized": True},
                                 persist=saved.append, api_key="dummy", runner_socket=runner_path,
                                 gateway_dir=gateway_root, sender=sender)
        thread.join(5)
        self.assertEqual(len(calls), 1, (result, diagnostic.decode(errors="replace"), materialization))
        self.assertTrue(result["generator"]["completed"], (result, diagnostic.decode(errors="replace")))
        self.assertEqual(result["generator"]["exit_code"], 0)
        self.assertEqual(len(saved), 2)


if __name__ == "__main__":
    unittest.main()
