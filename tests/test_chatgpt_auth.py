import base64
import hashlib
import json
import io
from contextlib import redirect_stdout
import http.client
import socket
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

from piengine.chatgpt_auth import AuthAttempt, AuthError, CallbackServer, handler_for, visible_models, main


class OAuthCallbackTests(unittest.TestCase):
    def attempt(self, registration=None):
        return AuthAttempt("http://127.0.0.1:12345/auth/callback", "urn:uuid:host", registration)

    def callback(self, attempt, **overrides):
        values = {"state": attempt.state, "code": "one-use-code", "client_id": "oaiapp_example"}
        values.update(overrides)
        return "/auth/callback?" + urlencode(values)

    def test_registration_contract_and_pkce(self):
        attempt = self.attempt()
        query = parse_qs(urlsplit(attempt.authorization_url).query)
        self.assertEqual(query["client_id"], ["dynamic_agent_client"])
        self.assertEqual(query["agent_name_hint"], ["pi-engine"])
        self.assertEqual(query["resource"], ["https://api.openai.com/v1"])
        expected = base64.urlsafe_b64encode(hashlib.sha256(attempt.verifier.encode()).digest()).rstrip(b"=").decode()
        self.assertEqual(query["code_challenge"], [expected])
        self.assertIn("chatgpt.tokens.use.direct", query["scope"][0].split())
        self.assertNotIn(attempt.verifier, attempt.authorization_url)
        other = self.attempt()
        self.assertNotEqual(attempt.state, other.state)
        self.assertNotEqual(attempt.nonce, other.nonce)

    def test_exchange_uses_issued_id_and_exact_redirect(self):
        attempt = self.attempt()
        form = attempt.accept_callback(self.callback(attempt))
        self.assertEqual(form["client_id"], "oaiapp_example")
        self.assertEqual(form["redirect_uri"], attempt.redirect_uri)
        self.assertEqual(form["code_verifier"], attempt.verifier)
        self.assertNotIn("client_secret", form)
        with self.assertRaisesRegex(AuthError, "callback_replayed"):
            attempt.accept_callback(self.callback(attempt))

    def test_wrong_state_or_duplicate_does_not_consume_attempt(self):
        for kind in ("state", "duplicate"):
            attempt = self.attempt()
            path = self.callback(attempt, state="wrong") if kind == "state" else self.callback(attempt) + "&code=second"
            with self.assertRaises(AuthError):
                attempt.accept_callback(path)
            self.assertFalse(attempt.consumed)
            self.assertEqual(attempt.accept_callback(self.callback(attempt))["code"], "one-use-code")

    def test_denial_consumes_attempt_and_sanitizes_description(self):
        attempt = self.attempt()
        with self.assertRaisesRegex(AuthError, "^consent_denied$"):
            attempt.accept_callback(self.callback(attempt, error="access_denied", error_description="private detail"))
        self.assertTrue(attempt.consumed)

    def test_unicode_state_cannot_cancel_pending_login(self):
        attempt = self.attempt()
        with self.assertRaisesRegex(AuthError, "state_mismatch"):
            attempt.accept_callback(self.callback(attempt, state="é"))
        self.assertFalse(attempt.consumed)

    def test_dynamic_id_missing_code_and_client_change_rejected(self):
        cases = [(None, {"client_id": "dynamic_agent_client"}),
                 (None, {"client_id": ""}), (None, {"code": ""}),
                 ({"client_id": "oaiapp_old", "sub": "user"}, {"client_id": "oaiapp_new"})]
        for registration, values in cases:
            with self.subTest(values=values):
                attempt = self.attempt(registration)
                with self.assertRaises(AuthError):
                    attempt.accept_callback(self.callback(attempt, **values))

    def test_returning_callback_may_omit_id(self):
        attempt = self.attempt({"client_id": "oaiapp_old", "sub": "user"})
        query = parse_qs(urlsplit(attempt.authorization_url).query)
        self.assertEqual(query["client_id"], ["oaiapp_old"])
        self.assertNotIn("agent_name_hint", query)
        path = "/auth/callback?" + urlencode({"state": attempt.state, "code": "fresh"})
        self.assertEqual(attempt.accept_callback(path)["client_id"], "oaiapp_old")

    def test_invalid_paths_bounded(self):
        for path in ("https://elsewhere/auth/callback", "/other?state=x", "/auth/callback#fragment", "x" * 16385):
            with self.subTest(path=path[:30]), self.assertRaises(AuthError):
                self.attempt().accept_callback(path)

    @patch("piengine.chatgpt_auth.request_json")
    def test_catalog_filters_hidden_and_invalid_slugs(self, request):
        request.return_value = {"models": [{"slug": "visible", "visibility": "list"},
                                            {"slug": "hidden", "visibility": "hide"},
                                            {"slug": "injected\nvalue", "visibility": "list"}]}
        self.assertEqual(visible_models({"access_token": "secret"}), ["visible"])
        self.assertNotIn("secret", json.dumps(request.return_value))
        for response in ({"data": []}, {"models": []}):
            request.return_value = response
            with self.assertRaises(AuthError):
                visible_models({"access_token": "secret"})


class CallbackHTTPTests(unittest.TestCase):
    def setUp(self):
        self.server = CallbackServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
        self.attempt = AuthAttempt(f"http://127.0.0.1:{self.server.server_port}/auth/callback", "urn:uuid:host")
        self.server.RequestHandlerClass = handler_for(self.attempt, None)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(1)

    def request(self, path, host=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=2)
        try:
            connection.request("GET", path, headers={} if host is None else {"Host": host})
            response = connection.getresponse()
            result = response.status, response.read()
            return result
        finally:
            connection.close()

    def test_terminal_success_cannot_be_changed_by_callback_replay(self):
        self.attempt.consumed = self.attempt.done = True
        status, _ = self.request("/auth/callback?state=" + self.attempt.state + "&code=repeat")
        self.assertEqual(status, 409)
        self.assertIsNone(self.attempt.error)
        self.assertEqual(self.request("/done")[0], 200)

    def test_invalid_host_rejected(self):
        self.assertEqual(self.request("/start", host="attacker.invalid")[0], 400)
        self.assertFalse(self.attempt.done)


    def test_incomplete_headers_have_absolute_deadline(self):
        self.server.header_timeout = .15
        connection = socket.create_connection(("127.0.0.1", self.server.server_port), timeout=1)
        start = time.monotonic()
        try:
            connection.sendall(b"GET /start HTTP/1.1\r\nHost: ")
            while time.monotonic() - start < .4:
                try:
                    connection.sendall(b"x")
                except OSError:
                    break
                time.sleep(.02)
            try:
                self.assertEqual(connection.recv(1024), b"")
            except ConnectionResetError:
                pass  # macOS may reset instead of delivering an orderly EOF.
            self.assertLess(time.monotonic() - start, .7)
        finally:
            connection.close()
        self.assertFalse(self.attempt.done)


class CheckCommandTests(unittest.TestCase):
    def invoke(self, live, extra=()):
        with patch("piengine.chatgpt_auth.SessionStore"), \
                patch("piengine.chatgpt_session.get_access_token", return_value="private-token"), \
                patch("piengine.chatgpt_auth.visible_models", return_value=["gpt-5.6-luna"]), \
                patch("piengine.codex_access.run_connection", return_value={
                    "status": "verified_live" if live else "error", "live_model_verified": live,
                    "app_campaign_ready": False, "model": "gpt-5.6-luna"}) as run, \
                patch("piengine.codex_access.save_report") as save, \
                patch("piengine.codex_access.record_usage") as usage, redirect_stdout(io.StringIO()) as output:
            code = main(["check", *extra])
            self.assertNotIn("private-token", output.getvalue())
            return code, json.loads(output.getvalue()), run, save, usage

    def test_check_uses_only_catalog_model_and_host_token(self):
        code, report, run, save, usage = self.invoke(True)
        self.assertEqual(code, 0)
        self.assertTrue(report["live_model_verified"])
        run.assert_called_once_with(model="gpt-5.6-luna", api_key="private-token",
                                    auth_mode="chatgpt_plan", diagnostic_capture=False)
        self.assertNotIn("private-token", str(save.call_args))
        self.assertNotIn("private-token", str(usage.call_args))

    def test_diagnose_flag_enables_capture(self):
        code, report, run, save, usage = self.invoke(False, ["--diagnose"])
        run.assert_called_once_with(model="gpt-5.6-luna", api_key="private-token",
                                    auth_mode="chatgpt_plan", diagnostic_capture=True)
        usage.assert_called_once()

    def test_failed_live_check_exits_nonzero(self):
        code, report, _, _, _ = self.invoke(False)
        self.assertEqual(code, 2)
        self.assertFalse(report["live_model_verified"])

    def test_unavailable_model_is_never_sent(self):
        code, report, run, save, usage = self.invoke(False, ["--model", "unavailable"])
        self.assertEqual(code, 2)
        self.assertEqual(report["reason"], "model_not_in_catalog")
        run.assert_not_called()
        save.assert_not_called()
        usage.assert_not_called()



if __name__ == "__main__":
    unittest.main()
