"""Loopback-only contract tests; no model calls or provider credentials are used."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
import http.client
import io
import json
import socket
import threading
import time
import unittest
from unittest.mock import patch

from piengine.model_broker import (Broker, UPSTREAM_URL, UpstreamRequest, UpstreamResponse,
                                  _DeadlineHTTPSConnection, _transport)


SECRET = "test-provider-key-never-log"
MODEL = "fixture-text-model"


class RecordingTransport:
    def __init__(self, factory=None):
        self.requests = []
        self.lock = threading.Lock()
        self.factory = factory
        self.closed = 0

    def __call__(self, request):
        with self.lock:
            self.requests.append(request)
        if self.factory:
            return self.factory(request)
        stream = json.loads(request.body).get("stream", False)
        body = b"data: {}\n\n" if stream else b'{"output":[]}'
        return UpstreamResponse(200, {"Content-Type": "text/event-stream" if stream else "application/json",
                                     "Content-Length": str(len(body))}, [body], self.close)

    def close(self):
        with self.lock:
            self.closed += 1


class BrokerTests(unittest.TestCase):
    def broker(self, transport=None, **kwargs):
        transport = transport or RecordingTransport()
        broker = Broker(SECRET, MODEL, transport=transport, **kwargs)
        self.addCleanup(broker.close)
        broker.start()
        return broker, transport

    def request(self, broker, payload=None, *, headers=None, method="POST", path="/v1/responses",
                body=None):
        if body is None:
            body = json.dumps(payload if payload is not None else {"model": MODEL, "input": "ping"}).encode()
        sent_headers = {"Authorization": "Bearer " + broker.token, "Content-Type": "application/json"}
        sent_headers.update(headers or {})
        connection = http.client.HTTPConnection("127.0.0.1", broker.port, timeout=3)
        try:
            connection.request(method, path, body=body, headers=sent_headers)
            response = connection.getresponse()
            return response.status, response.read(), dict(response.getheaders())
        finally:
            connection.close()

    def raw(self, broker, headers, body=b"{}", method="POST", path="/v1/responses"):
        request = f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{broker.port}\r\n"
        request += "Authorization: Bearer " + broker.token + "\r\nContent-Type: application/json\r\n"
        request += "\r\n".join(headers) + "\r\n\r\n"
        with socket.create_connection(("127.0.0.1", broker.port), timeout=3) as connection:
            connection.sendall(request.encode() + body)
            response = http.client.HTTPResponse(connection)
            response.begin()
            return response.status, response.read()

    def test_key_stays_in_fixed_upstream_request_and_headers_are_minimal(self):
        broker, transport = self.broker(max_output_tokens=32)
        status, body, headers = self.request(broker, {"model": MODEL, "input": "ping", "store": True,
                                                   "max_output_tokens": 999,
                                                   "client_metadata": {"private": "host information"}},
                                             headers={"Cookie": "do-not-forward", "X-Secret": "private"})
        self.assertEqual((status, body), (200, b'{"output":[]}'))
        request = transport.requests[0]
        payload = json.loads(request.body)
        self.assertEqual((request.url, request.method), (UPSTREAM_URL, "POST"))
        self.assertEqual(dict(request.headers), {"Authorization": "Bearer " + SECRET,
                                               "Content-Type": "application/json", "Accept": "application/json"})
        self.assertNotIn(SECRET, repr(request))
        self.assertNotIn(broker.token, request.body.decode())
        self.assertFalse(payload["store"])
        self.assertNotIn("client_metadata", payload)
        self.assertEqual(payload["max_output_tokens"], 32)
        self.assertEqual(payload["service_tier"], "default")
        self.assertEqual(headers["Connection"], "close")
        self.assertEqual(transport.closed, 1)
        self.assertEqual(broker.report()["completed_requests"], 1)

    def test_local_tools_are_disabled_by_default(self):
        broker, transport = self.broker()
        status, _, _ = self.request(broker, {"model": MODEL, "input": "ping", "tool_choice": "required",
                                           "parallel_tool_calls": True,
                                           "tools": [{"type": "function", "name": "shell"},
                                                     {"type": "custom", "name": "patch"}]})
        self.assertEqual(status, 200)
        payload = json.loads(transport.requests[0].body)
        self.assertEqual(payload["tools"], [])
        self.assertEqual(payload["tool_choice"], "none")
        self.assertFalse(payload["parallel_tool_calls"])
        self.assertEqual(broker.report()["tool_mode"], "disabled")

    def test_chatgpt_plan_forces_streaming_inline_input_without_output_token_cap(self):
        broker, transport = self.broker(auth_mode="chatgpt_plan", max_output_tokens=7)
        original = "Literal text must survive exactly."
        status, body, headers = self.request(broker, {
            "model": MODEL, "input": original, "stream": False, "store": True,
            "instructions": "Reply briefly.", "max_output_tokens": 99,
            "temperature": 0.5, "top_p": 0.8, "truncation": "auto",
            "metadata": {"private": "caller value"}, "user": "caller-id",
            "safety_identifier": "caller-id", "prompt_cache_retention": "24h",
            "client_metadata": {"private": "machine"},
        })
        self.assertEqual((status, body), (200, b"data: {}\n\n"))
        self.assertEqual(headers["Content-Type"], "text/event-stream")
        sent = json.loads(transport.requests[0].body)
        self.assertEqual(sent["input"], [{"role": "user", "content": [
            {"type": "input_text", "text": original}]}])
        self.assertEqual(sent["instructions"], "Reply briefly.")
        self.assertTrue(sent["stream"])
        self.assertFalse(sent["store"])
        for name in ("max_output_tokens", "temperature", "top_p", "truncation",
                     "metadata", "user", "safety_identifier", "prompt_cache_retention",
                     "client_metadata"):
            self.assertNotIn(name, sent)
        self.assertEqual(dict(transport.requests[0].headers), {
            "Authorization": "Bearer " + SECRET, "Content-Type": "application/json",
            "Accept": "text/event-stream"})
        self.assertEqual(broker.report()["auth_mode"], "chatgpt_plan")
        self.assertIsNone(broker.report()["max_output_tokens"])

    def test_chatgpt_plan_rejects_system_messages_without_reinterpreting_them(self):
        broker, transport = self.broker(auth_mode="chatgpt_plan")
        for role in ("system",):
            self.assertEqual(self.request(broker, {"model": MODEL, "input": [
                {"role": role, "content": "trusted instructions"},
                {"role": "user", "content": "ping"}]})[0], 400)
        self.assertEqual(transport.requests, [])
        self.assertEqual(broker.report()["forwarded_requests"], 0)
        messages = [{"role": "developer", "content": "trusted instructions"},
                    {"role": "user", "content": "ping"}]
        self.assertEqual(self.request(broker, {"model": MODEL, "input": messages})[0], 200)
        self.assertEqual(json.loads(transport.requests[0].body)["input"], messages)

    def test_chatgpt_plan_preserves_fixed_scope_and_tool_free_policy(self):
        broker, transport = self.broker(auth_mode="chatgpt_plan")
        for changes in ({"model": "other"}, {"previous_response_id": "stored"},
                        {"conversation": "stored"}, {"background": True},
                        {"prompt": {"id": "stored"}}, {"stream": "true"},
                        {"tools": [{"type": "web_search"}]},
                        {"input": [{"type": "item_reference", "id": "stored"}]},
                        {"input": [{"type": "function_call_output", "call_id": "call",
                                    "output": "text"}]}):
            with self.subTest(changes=changes):
                self.assertEqual(self.request(broker, {"model": MODEL, "input": "ping",
                                                       **changes})[0], 400)
        self.assertEqual(transport.requests, [])
        self.assertEqual(self.request(broker, {"model": MODEL, "input": "ping",
                                               "tools": [{"type": "function", "name": "shell"}],
                                               "tool_choice": "required"})[0], 200)
        sent = json.loads(transport.requests[0].body)
        self.assertEqual(sent["tools"], [])
        self.assertEqual(sent["tool_choice"], "none")
        self.assertFalse(sent["parallel_tool_calls"])

    def inline_plan_tools(self):
        return {"type": "additional_tools", "id": "local-declarations", "role": "developer",
                "tools": [{"type": "namespace", "name": "functions", "description": "Local tools",
                           "tools": [{"type": "custom", "name": "patch", "description": "Local patch",
                                      "format": {"type": "text"}},
                                     {"type": "function", "name": "read", "description": "Local read",
                                      "parameters": {"type": "object", "properties": {}}, "strict": True}]}]}

    def test_chatgpt_plan_discards_valid_inline_local_tools_before_forwarding(self):
        broker, transport = self.broker(auth_mode="chatgpt_plan")
        messages = [{"role": "developer", "content": "Keep original instructions."},
                    {"role": "user", "content": "ping"}]
        self.assertEqual(self.request(broker, {"model": MODEL,
                                               "input": [self.inline_plan_tools(), *messages]})[0], 200)
        sent = json.loads(transport.requests[0].body)
        self.assertEqual(sent["input"], messages)
        self.assertEqual(sent["tools"], [])
        self.assertEqual(sent["tool_choice"], "none")
        self.assertFalse(sent["parallel_tool_calls"])

    def test_inline_tool_compatibility_does_not_enable_hosted_unknown_or_malformed_tools(self):
        broker, transport = self.broker(auth_mode="chatgpt_plan")
        cases = []
        for changes in ({"role": "system"}, {"role": "user"}, {"tools": "invalid"},
                        {"id": 42}, {"encrypted_content": "opaque"},
                        {"content": "instruction outside the allowed declaration"}):
            cases.append({**self.inline_plan_tools(), **changes})
        for tool in ({"type": "web_search"}, {"type": "file_search"},
                     {"type": "item_reference", "id": "stored"},
                     {"type": "namespace", "name": "nested", "tools": []},
                     {"type": "function", "name": "read"},
                     {"type": "function", "name": "read", "parameters": {}, "strict": "true"},
                     {"type": "function", "name": "read", "parameters": {}, "id": "stored"},
                     {"type": "function", "name": "read", "parameters": {}, "file_url": "file:///x"},
                     {"type": "custom", "name": "patch", "format": "invalid"},
                     {"type": "custom", "name": ""},
                     {"type": "custom", "name": "patch", "description": {"private": "object"}},
                     "invalid"):
            declaration = self.inline_plan_tools()
            declaration["tools"][0]["tools"] = [tool]
            cases.append(declaration)
        for declaration in cases:
            with self.subTest(declaration=declaration):
                self.assertEqual(self.request(broker, {"model": MODEL, "input": [declaration]})[0], 400)
        self.assertEqual(transport.requests, [])
        self.assertEqual(broker.report()["forwarded_requests"], 0)

    def test_api_key_input_contract_still_rejects_inline_tool_declarations(self):
        broker, transport = self.broker()
        self.assertEqual(self.request(broker, {"model": MODEL,
                                               "input": [self.inline_plan_tools()]})[0], 400)
        self.assertEqual(transport.requests, [])

    def test_auth_mode_must_be_explicit_and_plan_local_tools_are_unavailable(self):
        for mode in (None, "chatgpt", "", True, []):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                Broker(SECRET, MODEL, auth_mode=mode)
        with self.assertRaises(ValueError):
            Broker(SECRET, MODEL, auth_mode="chatgpt_plan", allow_local_tools=True)
        broker = Broker(SECRET, MODEL, max_output_tokens=32)
        self.addCleanup(broker.close)
        self.assertEqual(broker.report()["auth_mode"], "api_key")
        self.assertEqual(broker.report()["max_output_tokens"], 32)

    def test_explicit_local_tool_mode_and_lower_token_limit(self):
        broker, transport = self.broker(allow_local_tools=True)
        tools = [{"type": "function", "name": "shell"}, {"type": "custom", "name": "patch"}]
        status, _, _ = self.request(broker, {"model": MODEL, "input": "ping", "max_output_tokens": 7,
                                           "tools": tools, "tool_choice": {"type": "function", "name": "shell"}})
        self.assertEqual(status, 200)
        sent = json.loads(transport.requests[0].body)
        self.assertEqual(sent["tools"], tools)
        self.assertEqual(sent["max_output_tokens"], 7)
        self.assertEqual(broker.report()["tool_mode"], "local")

    def local_tool_transcripts(self):
        return [
            {"type": "function_call", "call_id": "call_function", "name": "read_file",
             "arguments": '{"path":"fixture.txt"}'},
            {"type": "function_call_output", "call_id": "call_function", "output": "fixture text"},
            {"type": "custom_tool_call", "call_id": "call_custom", "name": "apply_patch",
             "input": "synthetic patch text"},
            {"type": "custom_tool_call_output", "call_id": "call_custom", "output": ""},
        ]

    def test_complete_local_tool_transcripts_strip_optional_item_ids(self):
        broker, transport = self.broker(allow_local_tools=True)
        original = self.local_tool_transcripts()
        for identity in ({}, {"id": None}, {"id": "local-output-item"}):
            with self.subTest(identity=identity):
                items = [{**item, **identity, "status": "completed"} for item in original]
                self.assertEqual(self.request(broker, {"model": MODEL, "input": items})[0], 200)
                forwarded = json.loads(transport.requests[-1].body)["input"]
                self.assertEqual(forwarded, [{**item, "status": "completed"} for item in original])
                self.assertTrue(all("id" not in item for item in forwarded))
        self.assertEqual(len(transport.requests), 3)

    def test_local_tool_transcripts_require_complete_typed_inline_fields(self):
        broker, transport = self.broker(allow_local_tools=True)
        for original in self.local_tool_transcripts():
            invalid = []
            for field in original:
                invalid.append({key: value for key, value in original.items() if key != field})
                for value in (None, 7, [], {}):
                    invalid.append({**original, field: value})
            for field in ("call_id", "name"):
                if field in original:
                    for value in ("", " "):
                        invalid.append({**original, field: value})
            invalid.extend({**original, "id": value} for value in (True, 7, [], {}))
            invalid.extend([
                {"type": original["type"], "id": "stored-item"},
                {**original, "encrypted_content": "opaque-content"},
                {**original, "status": None},
                {**original, "unexpected": "field"},
            ])
            for item in invalid:
                with self.subTest(kind=original["type"], item=item):
                    self.assertEqual(self.request(broker, {"model": MODEL, "input": [item]})[0], 400)
        self.assertEqual(transport.requests, [])
        self.assertEqual(broker.report()["forwarded_requests"], 0)

    def test_local_tool_ids_do_not_enable_references_opaque_items_or_disabled_tools(self):
        enabled, enabled_transport = self.broker(allow_local_tools=True)
        disabled, disabled_transport = self.broker()
        for item in ({"id": "stored-item"},
                     {"type": "item_reference", "id": "stored-item"},
                     {"type": "reasoning", "id": "reasoning-item", "encrypted_content": "opaque"}):
            with self.subTest(item=item):
                self.assertEqual(self.request(enabled, {"model": MODEL, "input": [item]})[0], 400)
        for original in self.local_tool_transcripts():
            for identity in ({}, {"id": None}, {"id": "local-output-item"}):
                with self.subTest(kind=original["type"], identity=identity):
                    item = {**original, **identity}
                    self.assertEqual(self.request(disabled, {"model": MODEL, "input": [item]})[0], 400)
        self.assertEqual(enabled_transport.requests, [])
        self.assertEqual(disabled_transport.requests, [])

    def test_sse_bytes_are_streamed_unchanged(self):
        broker, _ = self.broker()
        status, body, headers = self.request(broker, {"model": MODEL, "input": "ping", "stream": True})
        self.assertEqual((status, body), (200, b"data: {}\n\n"))
        self.assertEqual(headers["Content-Type"], "text/event-stream")

    def test_missing_wrong_and_duplicate_auth_are_rejected(self):
        broker, transport = self.broker()
        for authorization in ("", "Bearer wrong", "Basic anything"):
            with self.subTest(authorization=authorization):
                self.assertEqual(self.request(broker, headers={"Authorization": authorization})[0], 401)
        self.assertEqual(self.raw(broker, ["Authorization: Bearer duplicate", "Content-Length: 2"])[0], 401)
        self.assertEqual(len(transport.requests), 0)

    def test_path_host_and_method_cannot_change_upstream(self):
        broker, transport = self.broker()
        for path in ("/responses", "/v1/responses?x=1", "https://example.org/v1/responses",
                     "//example.org/v1/responses", "/v1/%72esponses", "/v1/responses/"):
            with self.subTest(path=path):
                self.assertEqual(self.request(broker, path=path)[0], 404)
        for method in ("GET", "PUT", "CONNECT", "OPTIONS", "TRACE", "PATCH", "DELETE"):
            with self.subTest(method=method):
                self.assertEqual(self.request(broker, method=method)[0], 405)
        self.assertEqual(self.request(broker, headers={"Host": "evil.example"})[0], 400)
        self.assertEqual(len(transport.requests), 0)

    def test_conflicting_missing_negative_and_oversized_lengths(self):
        broker, transport = self.broker(max_request_bytes=100)
        for headers, expected in (([], 411), (["Content-Length: -1"], 411),
                                  (["Content-Length: +2"], 411),
                                  (["Content-Length: 2", "Content-Length: 2"], 411),
                                  (["Content-Length: 2, 2"], 411),
                                  (["Content-Length: 101"], 413),
                                  (["Content-Length: " + "9" * 100], 413)):
            with self.subTest(headers=headers):
                self.assertEqual(self.raw(broker, headers)[0], expected)
        self.assertEqual(len(transport.requests), 0)

    def test_transfer_encoding_upgrade_expect_and_content_encoding_rejected(self):
        broker, transport = self.broker()
        for header in ("Transfer-Encoding: chunked", "Upgrade: websocket",
                       "Content-Encoding: gzip", "Connection: upgrade"):
            with self.subTest(header=header):
                self.assertEqual(self.raw(broker, ["Content-Length: 2", header])[0], 400)
        self.assertEqual(self.raw(broker, ["Content-Length: 2", "Expect: 100-continue"])[0], 417)
        self.assertEqual(self.request(broker, headers={"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(len(transport.requests), 0)

    def test_bad_json_shapes_models_and_stored_requests_fail_closed(self):
        broker, transport = self.broker()
        bodies = [b"not json", b"[]", b"null", b'{"model":"x","model":"y","input":"ping"}',
                  b'{"model":"fixture-text-model","input":"x","temperature":NaN}']
        for body in bodies:
            with self.subTest(body=body):
                self.assertEqual(self.request(broker, body=body)[0], 400)
        for changes in ({"model": "other-model"}, {"input": {}}, {"stream": "true"},
                        {"max_output_tokens": True}, {"max_output_tokens": 0},
                        {"previous_response_id": "secret-id"}, {"conversation": "id"},
                        {"background": True}, {"prompt": {"id": "p"}}, {"unknown": "x"},
                        {"service_tier": "priority"}, {"service_tier": "flex"}):
            with self.subTest(changes=changes):
                self.assertEqual(self.request(broker, {"model": MODEL, "input": "ping", **changes})[0], 400)
        self.assertEqual(len(transport.requests), 0)

    def test_hosted_tools_remote_content_and_hosted_choices_denied(self):
        broker, transport = self.broker()
        for tool in ("web_search", "file_search", "code_interpreter", "image_generation", "mcp", "computer"):
            with self.subTest(tool=tool):
                self.assertEqual(self.request(broker, {"model": MODEL, "input": "ping",
                                                       "tools": [{"type": tool}]})[0], 400)
        for nested in ({"image_url": "https://example.com"}, {"file_url": "file:///etc/passwd"},
                       {"type": "input_file", "file_id": "x"}, {"type": "input_image", "detail": "high"}):
            with self.subTest(nested=nested):
                self.assertEqual(self.request(broker, {"model": MODEL, "input": [{"content": [nested]}]})[0], 400)
        self.assertEqual(self.request(broker, {"model": MODEL, "input": "ping",
                                              "tool_choice": {"type": "web_search"}})[0], 400)
        self.assertEqual(len(transport.requests), 0)

    def test_text_strings_are_not_rewritten(self):
        broker, transport = self.broker()
        original = 'Literal image_url, file_url, https://example.com and {"type":"input_image"} are text.'
        self.assertEqual(self.request(broker, {"model": MODEL, "input": original})[0], 200)
        self.assertEqual(json.loads(transport.requests[0].body)["input"], original)

    def test_stored_references_ids_opaque_reasoning_and_unknown_input_types_are_rejected(self):
        broker, transport = self.broker()
        for item in ({"type": "item_reference", "id": "msg_from_another_session"},
                     {"type": "message", "role": "user", "id": "msg_existing"},
                     {"type": "reasoning", "encrypted_content": "opaque-existing-content"},
                     {"type": "new_hosted_tool", "content": "text"},
                     {"type": "function_call_output", "call_id": "x", "output": "result"},
                     {"role": "user", "content": [{"type": "input_text", "text": "x", "id": "existing"}]}):
            with self.subTest(item=item):
                self.assertEqual(self.request(broker, {"model": MODEL, "input": [item]})[0], 400)
        self.assertEqual(len(transport.requests), 0)
        messages = [{"role": "developer", "content": [{"type": "input_text", "text": "instruction"}]},
                    {"type": "message", "role": "user", "content": "ping"}]
        self.assertEqual(self.request(broker, {"model": MODEL, "input": messages})[0], 200)
        self.assertEqual(json.loads(transport.requests[0].body)["input"], messages)
        with_id = [{"type": "message", "role": "user", "content": "inline text", "id": "local-id"}]
        self.assertEqual(self.request(broker, {"model": MODEL, "input": with_id})[0], 200)
        forwarded = json.loads(transport.requests[1].body)["input"]
        self.assertEqual(forwarded, [{"type": "message", "role": "user", "content": "inline text"}])

    def test_request_limit_is_shared_and_atomic(self):
        broker, transport = self.broker(max_requests=3, max_clients=32)
        with ThreadPoolExecutor(max_workers=12) as pool:
            statuses = list(pool.map(lambda _: self.request(broker)[0], range(12)))
        self.assertEqual(statuses.count(200), 3)
        self.assertEqual(statuses.count(429), 9)
        self.assertEqual(len(transport.requests), 3)
        self.assertEqual(broker.report()["forwarded_requests"], 3)

    def test_upstream_failure_consumes_cap_without_retry_or_secret_logs(self):
        def fail(request):
            raise RuntimeError(SECRET + " " + request.headers["Authorization"] + " private-input")
        broker, transport = self.broker(RecordingTransport(fail), max_requests=1)
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            status, body, _ = self.request(broker)
            self.assertEqual(status, 502)
            self.assertEqual(self.request(broker)[0], 429)
        self.assertEqual(len(transport.requests), 1)
        rendered = json.dumps(broker.report()) + body.decode() + output.getvalue()
        for secret in (SECRET, broker.token, "private-input"):
            self.assertNotIn(secret, rendered)
        self.assertEqual(output.getvalue(), "")

    def test_upstream_redirect_error_and_wrong_media_never_forward_error_body(self):
        for status, headers, code in ((302, {"Location": "https://evil.example/"}, "upstream_redirect"),
                                     (401, {}, "upstream_status"),
                                     (500, {}, "upstream_status"),
                                     (200, {"Content-Type": "text/html"}, "upstream_content_type"),
                                     (200, {"Content-Type": "application/json", "Content-Encoding": "gzip"},
                                      "upstream_content_type")):
            with self.subTest(status=status, headers=headers):
                transport = RecordingTransport(lambda _: UpstreamResponse(status, headers, [SECRET.encode()]))
                broker, _ = self.broker(transport)
                result, body, _ = self.request(broker)
                self.assertEqual(result, 502)
                self.assertEqual(json.loads(body)["error"]["code"], code)
                self.assertNotIn(SECRET.encode(), body)
                self.assertEqual(len(transport.requests), 1)

    def test_diagnostic_capture_samples_privately_and_still_fails_closed(self):
        body = b'data: {"type":"response.completed"}\n\n'
        headers = {"Set-Cookie": "sid=do-not-store", "Content-Length": str(len(body))}
        transport = RecordingTransport(lambda _: UpstreamResponse(200, headers, [body]))
        broker, _ = self.broker(transport, auth_mode="chatgpt_plan", diagnostic_capture=True)
        status, resp, _ = self.request(broker, {"model": MODEL, "input": "ping"})
        self.assertEqual(status, 502)
        self.assertEqual(json.loads(resp)["error"]["code"], "upstream_content_type")
        self.assertEqual(broker.report()["completed_requests"], 0)
        diag = broker.report()["upstream_diagnostic"]
        self.assertEqual(diag["upstream_status"], 200)
        self.assertIn("set-cookie", diag["header_names"])
        self.assertNotIn("set-cookie", diag["safe_header_values"])
        self.assertNotIn("do-not-store", json.dumps(diag))
        self.assertIn("response.completed", diag["body_prefix"])

    def test_diagnostic_capture_is_off_by_default(self):
        transport = RecordingTransport(lambda _: UpstreamResponse(200, {"Content-Length": "1"}, [b"x"]))
        broker, _ = self.broker(transport, auth_mode="chatgpt_plan")
        self.assertEqual(self.request(broker, {"model": MODEL, "input": "ping"})[0], 502)
        self.assertIsNone(broker.report()["upstream_diagnostic"])

    def test_response_size_bound_before_headers_and_during_stream(self):
        for headers in ({"Content-Type": "application/json", "Content-Length": "100"},
                        {"Content-Type": "application/json"}):
            with self.subTest(headers=headers):
                broker, _ = self.broker(RecordingTransport(
                    lambda _: UpstreamResponse(200, headers, [b"x" * 9])), max_response_bytes=8)
                self.assertEqual(self.request(broker)[0], 502)
        broker, _ = self.broker(RecordingTransport(lambda _: UpstreamResponse(
            200, {"Content-Type": "application/json"}, [b"12345", b"6789"])), max_response_bytes=8)
        with self.assertRaises(http.client.IncompleteRead):
            self.request(broker)
        self.assertEqual(broker.report()["errors"]["upstream_too_large"], 1)
        self.assertEqual(broker.report()["completed_requests"], 0)

    def test_upstream_incomplete_length_does_not_finish_response(self):
        broker, _ = self.broker(RecordingTransport(lambda _: UpstreamResponse(
            200, {"Content-Type": "application/json", "Content-Length": "7"}, [b"short"])))
        with self.assertRaises(http.client.IncompleteRead):
            self.request(broker)
        self.assertEqual(broker.report()["errors"]["upstream_incomplete"], 1)

    def test_deadline_stops_slow_response(self):
        def delayed():
            yield b"first"
            time.sleep(0.15)
            yield b"late"
        broker, _ = self.broker(RecordingTransport(lambda _: UpstreamResponse(
            200, {"Content-Type": "application/json"}, delayed())), timeout=0.08)
        started = time.monotonic()
        with self.assertRaises(http.client.IncompleteRead):
            self.request(broker)
        self.assertLess(time.monotonic() - started, 0.5)
        time.sleep(0.1)
        self.assertEqual(broker.report()["errors"].get("upstream_timeout"), 1)

    def test_header_and_body_slowloris_deadlines(self):
        broker, transport = self.broker(header_timeout=0.08, body_timeout=0.08)
        for prefix in (b"POST /v1/responses HTTP/1.1\r\nHost: ",
                       (f"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{broker.port}\r\n"
                        f"Authorization: Bearer {broker.token}\r\nContent-Type: application/json\r\n"
                        "Content-Length: 100\r\n\r\n{").encode()):
            with self.subTest(phase="headers" if prefix.endswith(b": ") else "body"):
                with socket.create_connection(("127.0.0.1", broker.port), timeout=1) as connection:
                    connection.sendall(prefix)
                    started = time.monotonic()
                    while time.monotonic() - started < 0.3:
                        time.sleep(0.02)
                        try:
                            connection.sendall(b"x")
                        except OSError:
                            break
                    connection.settimeout(0.3)
                    try:
                        received = connection.recv(4096)
                    except ConnectionResetError:
                        received = b""
                    self.assertTrue(received == b"" or b"408" in received)
        self.assertEqual(len(transport.requests), 0)

    def test_session_expiry_and_close_are_final(self):
        broker, transport = self.broker(max_session_seconds=0.05)
        time.sleep(0.06)
        # An expired session may close the socket at its hard deadline before an
        # HTTP error can be delivered. Either way it must never forward.
        try:
            self.assertEqual(self.request(broker)[0], 410)
        except (OSError, http.client.RemoteDisconnected):
            pass
        self.assertEqual(len(transport.requests), 0)
        self.assertEqual(broker.report()["status"], "expired")
        broker.close()
        broker.close()
        self.assertEqual(broker.report()["status"], "closed")
        self.assertEqual(broker._api_key, "")
        with self.assertRaises(RuntimeError):
            broker.start()
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", broker.port), timeout=0.1)

    def test_close_interrupts_an_idle_client(self):
        broker, _ = self.broker(header_timeout=30)
        with socket.create_connection(("127.0.0.1", broker.port), timeout=1) as connection:
            connection.sendall(b"POST ")
            time.sleep(0.02)
            started = time.monotonic()
            broker.close()
            self.assertLess(time.monotonic() - started, 0.5)
            self.assertEqual(connection.recv(16), b"")

    def test_close_waits_for_late_cleanup_errors_before_closed_status(self):
        entered = threading.Event()

        def close():
            entered.set()
            time.sleep(0.08)
            raise RuntimeError(SECRET)

        broker, _ = self.broker(RecordingTransport(lambda _: UpstreamResponse(
            200, {"Content-Type": "application/json"}, [b"{}"], close)))
        self.assertEqual(self.request(broker)[0], 200)
        self.assertTrue(entered.wait(1))
        broker.close()
        report = broker.report()
        self.assertEqual(report["status"], "closed")
        self.assertEqual(report["active_handlers"], 0)
        self.assertEqual(report["errors"].get("upstream_close_error"), 1)
        self.assertNotIn(SECRET, json.dumps(report))

    def test_close_reports_closing_when_trusted_transport_cleanup_is_still_running(self):
        entered = threading.Event()
        release = threading.Event()

        def close():
            entered.set()
            release.wait(5)

        broker, _ = self.broker(RecordingTransport(lambda _: UpstreamResponse(
            200, {"Content-Type": "application/json"}, [b"{}"], close)))
        try:
            self.assertEqual(self.request(broker)[0], 200)
            self.assertTrue(entered.wait(1))
            started = time.monotonic()
            broker.close()
            self.assertLess(time.monotonic() - started, 2.5)
            self.assertEqual(broker.report()["status"], "closing")
            self.assertEqual(broker.report()["active_handlers"], 1)
        finally:
            release.set()
            deadline = time.monotonic() + 1
            while broker.report()["status"] != "closed" and time.monotonic() < deadline:
                time.sleep(0.01)
        self.assertEqual(broker.report()["status"], "closed")

    def test_constructor_validation_and_repr_exclude_key(self):
        for kwargs in ({"max_requests": 0}, {"max_output_tokens": True}, {"timeout": float("inf")},
                       {"max_response_bytes": -1}, {"max_request_bytes": 2 * 1024 * 1024 + 1},
                       {"allow_local_tools": "yes"}, {"max_session_seconds": 0}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                Broker(SECRET, MODEL, **kwargs)
        with self.assertRaises(ValueError):
            Broker("key\nheader", MODEL)
        broker = Broker(SECRET, MODEL)
        self.assertNotIn(SECRET, repr(broker))
        self.assertEqual(broker.report()["status"], "not_started")
        broker.close()

    def test_default_transport_is_fixed_and_has_no_redirect_retry(self):
        broker, capture = self.broker()
        self.request(broker)
        request = capture.requests[0]
        with patch("piengine.model_broker._DeadlineHTTPSConnection") as connection_cls:
            connection = connection_cls.return_value
            connection.getresponse.return_value.status = 307
            connection.getresponse.return_value.getheaders.return_value = [("Location", "https://evil.example")]
            response = _transport(request)
            self.assertEqual(response.status, 307)
            self.assertEqual(connection_cls.call_args.args, ("api.openai.com", 443))
            self.assertEqual(connection.request.call_args.args, ("POST", "/v1/responses"))
            self.assertEqual(connection.request.call_count, 1)
            response.close()

    def test_default_transport_dns_is_bounded_without_transmitting_any_request(self):
        release = threading.Event()
        entered = threading.Event()

        def resolver(*args, **kwargs):
            entered.set()
            release.wait(2)
            return []

        request = UpstreamRequest(UPSTREAM_URL, {}, b"secret-body", 0.08, time.monotonic() + 0.08)
        try:
            with patch("piengine.model_broker.socket.getaddrinfo", side_effect=resolver), \
                    patch("piengine.model_broker.socket.socket") as sock:
                started = time.monotonic()
                with self.assertRaises(TimeoutError):
                    _transport(request)
                self.assertTrue(entered.is_set())
                self.assertLess(time.monotonic() - started, 0.5)
                sock.assert_not_called()
        finally:
            release.set()

    def test_default_transport_preserves_connection_close_response_body(self):
        request = UpstreamRequest(UPSTREAM_URL, {}, b"{}", 1, time.monotonic() + 1)
        client, server = socket.socketpair()
        self.addCleanup(client.close)
        self.addCleanup(server.close)
        connection = _DeadlineHTTPSConnection("api.openai.com", 443, request=request)
        self.addCleanup(connection.abort)

        def respond():
            received = b""
            while b"\r\n\r\n" not in received:
                received += server.recv(1024)
            server.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                           b"Content-Length: 11\r\nConnection: close\r\n\r\n")
            time.sleep(0.01)
            server.sendall(b'{"ok":true}')
            server.shutdown(socket.SHUT_WR)

        worker = threading.Thread(target=respond, daemon=True)
        worker.start()
        with patch("piengine.model_broker._DeadlineHTTPSConnection", return_value=connection), \
                patch.object(connection, "connect", side_effect=lambda: connection._adopt(client)):
            response = _transport(request)
            self.assertEqual(b"".join(response.body), b'{"ok":true}')
            response.close()
        worker.join(timeout=1)


if __name__ == "__main__":
    unittest.main()
