"""OAuth credential tests with ephemeral signing keys and no remote requests."""
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

try:
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
except ImportError:
    raise unittest.SkipTest("Optional OAuth verification tests need requirements-auth.txt") from None

from piengine.chatgpt_session import (
    AuthError, SessionStore, ISSUER, RESOURCE, TOKEN_URL, JWKS_URL, MODELS_URL,
    get_access_token, refresh_session, request_json, validate_tokens,
)


class SessionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(cls.key.public_key()))
        cls.jwk.update(kid="fixture-key", use="sig", alg="RS256")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = SessionStore(Path(self.tmp.name) / "auth")
        self.client = "oaiapp_fixture"
        self.nonce = "fixture-nonce"
        self.host = self.store.host_id()
        self.jwks = patch("piengine.chatgpt_session.request_json", return_value={"keys": [self.jwk]})
        self.mock_http = self.jwks.start()
        self.addCleanup(self.jwks.stop)

    def token(self, **claims):
        values = {"iss": ISSUER, "aud": self.client, "sub": "fixture-account",
                  "exp": int(time.time()) + 3600, "iat": int(time.time()), "nonce": self.nonce}
        values.update(claims)
        return jwt.encode(values, self.key, algorithm="RS256", headers={"kid": "fixture-key"})

    def response(self, **updates):
        values = {"id_token": self.token(), "access_token": "fixture-access-secret",
                  "refresh_token": "fixture-refresh-secret", "token_type": "Bearer",
                  "scope": "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct",
                  "expires_in": 3600}
        values.update(updates)
        return values

    def session(self):
        return validate_tokens(self.response(), self.client, self.nonce, self.host)

    def assert_code(self, expected, callback):
        with self.assertRaises(AuthError) as caught:
            callback()
        self.assertEqual(str(caught.exception), expected)

    def test_valid_signature_and_private_separate_storage(self):
        session = self.session()
        with self.store.locked():
            self.store.save(session)
        self.assertEqual(self.store.selected(), session)
        self.assertEqual(self.store.registration(), {"client_id": self.client, "sub": "fixture-account"})
        self.assertTrue(self.store.status()["authenticated"])
        self.assertEqual(self.store.root.stat().st_mode & 0o777, 0o700)
        for path in self.store.root.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        safe = json.dumps(self.store.status())
        for secret in ["fixture-account", "fixture-access-secret", "fixture-refresh-secret", self.client]:
            self.assertNotIn(secret, safe)

    def test_state_host_persists_without_account_credentials(self):
        self.assertEqual(SessionStore(self.store.root).host_id(), self.host)
        self.assertEqual(self.store.status(), {"authenticated": False, "status": "not_authenticated",
                                              "registration_present": False})
        self.store.remember_registration(self.client)
        self.assertEqual(self.store.registration(), {"client_id": self.client})
        self.assertTrue(self.store.status()["registration_present"])
        self.assert_code("account_mismatch", lambda: self.store.remember_registration("oaiapp_other"))
        self.assert_code("invalid_client_id", lambda: self.store.remember_registration("dynamic_agent_client"))

    def test_lock_excludes_second_store(self):
        second = SessionStore(self.store.root)
        with self.store.locked():
            with self.assertRaisesRegex(AuthError, "auth_busy"):
                with second.locked():
                    self.fail("second flow acquired lock")
        with second.locked():
            pass

    def test_private_root_and_symlink_files_fail_closed(self):
        path = Path(self.tmp.name) / "public"
        path.mkdir(mode=0o755)
        self.assert_code("storage_permissions", lambda: SessionStore(path))
        target = self.store.root / "selected.json"
        target.symlink_to(self.store.root / "host.json")
        self.assert_code("storage_error", self.store.selected)

    def test_hardlink_and_public_credential_file_fail_closed(self):
        self.store.save(self.session())
        filename = next(self.store.root.glob("session-*.json"))
        os.link(filename, self.store.root / "extra-link")
        self.assert_code("storage_permissions", self.store.selected)
        (self.store.root / "extra-link").unlink()
        filename.chmod(0o644)
        self.assert_code("storage_permissions", self.store.selected)

    def test_bad_identity_and_signature_rejected(self):
        for overrides in [{"aud": "other"}, {"iss": "https://attacker.invalid"},
                          {"exp": int(time.time()) - 20}, {"iat": int(time.time()) + 100},
                          {"sub": ""}]:
            with self.subTest(overrides=overrides):
                self.assert_code("id_token_invalid", lambda: validate_tokens(
                    self.response(id_token=self.token(**overrides)), self.client, self.nonce, self.host))
        bad = jwt.encode({"sub": "fixture-account"}, self.other_key, algorithm="RS256", headers={"kid": "fixture-key"})
        self.assert_code("id_token_invalid", lambda: validate_tokens(self.response(id_token=bad), self.client, self.nonce, self.host))
        unsigned = jwt.encode({"sub": "fixture-account"}, key=None, algorithm="none")
        self.assert_code("id_token_invalid", lambda: validate_tokens(self.response(id_token=unsigned), self.client, self.nonce, self.host))

    def test_nonce_and_returning_identity_checked(self):
        self.assert_code("nonce_mismatch", lambda: validate_tokens(self.response(), self.client, "different", self.host))
        self.assert_code("account_mismatch", lambda: validate_tokens(
            self.response(id_token=self.token(sub="different")), self.client, self.nonce,
            self.host, previous=self.session()))
        self.assert_code("nonce_required", lambda: validate_tokens(self.response(), self.client, None, self.host))

    def test_missing_claims_or_duplicate_jwks_rejected(self):
        missing = jwt.encode({"iss": ISSUER, "aud": self.client, "sub": "x", "exp": int(time.time())+10},
                             self.key, algorithm="RS256", headers={"kid": "fixture-key"})
        self.assert_code("id_token_invalid", lambda: validate_tokens(self.response(id_token=missing), self.client, self.nonce, self.host))
        self.mock_http.return_value = {"keys": [self.jwk, self.jwk]}
        self.assert_code("id_token_invalid", lambda: self.session())

    def test_scope_and_malformed_token_response_rejected(self):
        self.assert_code("plan_usage_not_authorized", lambda: validate_tokens(
            self.response(scope="openid profile email"), self.client, self.nonce, self.host))
        for updates in [{"token_type": None}, {"expires_in": True}, {"expires_in": float("nan")},
                        {"expires_in": -1}, {"expires_in": 999999}, {"access_token": "secret\r\nheader"},
                        {"refresh_token": ""}, {"scope": None}]:
            with self.subTest(updates=updates):
                self.assert_code("token_response_invalid", lambda: validate_tokens(
                    self.response(**updates), self.client, self.nonce, self.host))

    def test_fresh_session_skips_refresh(self):
        self.store.save(self.session())
        self.mock_http.reset_mock()
        self.assertEqual(get_access_token(self.store), "fixture-access-secret")
        self.mock_http.assert_not_called()

    def expired(self):
        session = self.session()
        session["expires_at"] = time.time() - 1
        self.store.save(session)
        self.mock_http.reset_mock()
        return session

    def test_refresh_rotates_and_preserves_identity_when_id_omitted(self):
        previous = self.expired()
        response = self.response(access_token="new-access", refresh_token="new-refresh")
        del response["id_token"]
        self.mock_http.return_value = response
        updated = refresh_session(self.store)
        self.assertEqual(updated["access_token"], "new-access")
        self.assertEqual(updated["id_token"], previous["id_token"])
        self.assertEqual(updated["refresh_state"], "ready")
        self.mock_http.assert_called_once_with("POST", TOKEN_URL, form={
            "grant_type": "refresh_token", "client_id": self.client,
            "refresh_token": previous["refresh_token"], "resource": RESOURCE})

    def test_ambiguous_refresh_is_never_retried(self):
        self.expired()
        self.mock_http.side_effect = RuntimeError("secret-access-value")
        self.assert_code("reauthorization_required", lambda: refresh_session(self.store))
        self.assert_code("reauthorization_required", lambda: refresh_session(self.store))
        self.assertEqual(self.mock_http.call_count, 1)
        self.assertFalse(self.store.status()["authenticated"])

    def test_refresh_requires_rotated_token(self):
        self.expired()
        self.mock_http.return_value = self.response()
        self.assert_code("reauthorization_required", lambda: refresh_session(self.store))
        self.assertEqual(self.store.selected()["refresh_state"], "reauthorization_required")

    def test_refresh_storage_failure_leaves_durable_in_progress(self):
        self.expired()
        response = self.response(access_token="new-access", refresh_token="new-refresh")
        del response["id_token"]
        self.mock_http.return_value = response
        original, count = self.store.save, [0]
        def fail_after_marker(record):
            count[0] += 1
            if count[0] > 1:
                raise AuthError("storage_error")
            return original(record)
        with patch.object(self.store, "save", side_effect=fail_after_marker):
            self.assert_code("reauthorization_required", lambda: refresh_session(self.store))
        self.assertEqual(self.store.selected()["refresh_state"], "in_progress")
        self.assert_code("reauthorization_required", lambda: refresh_session(self.store))
        self.assertEqual(self.mock_http.call_count, 1)


class Response:
    status = 200
    def __init__(self, body=b'{"ok": true}', headers=None):
        self.body = body
        self.headers = headers or {"Content-Type": "application/json"}
        self.closed = False
    def getheader(self, name, default=None):
        return self.headers.get(name, default)
    def read1(self, count):
        value, self.body = self.body[:count], self.body[count:]
        return value
    def close(self):
        self.closed = True


class Connection:
    response = None
    def __init__(self, *args):
        self.sock = None
        self.aborted = False
        self.sent = None
    def request(self, *args, **kwargs):
        self.sent = (args, kwargs)
    def getresponse(self):
        return self.response
    def abort(self):
        self.aborted = True


class HttpTests(unittest.TestCase):
    def call(self, response, **kwargs):
        connection = Connection()
        connection.response = response
        with patch("piengine.chatgpt_session._Connection", return_value=connection):
            result = request_json("GET", MODELS_URL, **kwargs)
        return result, connection

    def test_fixed_url_and_direct_minimal_headers(self):
        result, connection = self.call(Response(), bearer="fixture-secret")
        self.assertEqual(result, {"ok": True})
        self.assertTrue(connection.aborted)
        self.assertEqual(connection.sent[0], ("GET", "/v1/models"))
        self.assertEqual(connection.sent[1]["headers"]["Authorization"], "Bearer fixture-secret")
        for url in ["https://evil.invalid", MODELS_URL + "?redirect=x", "http://api.openai.com/v1/models"]:
            with self.assertRaisesRegex(AuthError, "endpoint_not_allowed"):
                request_json("GET", url, bearer="fixture-secret")
        with self.assertRaisesRegex(AuthError, "request_invalid"):
            request_json("GET", JWKS_URL, bearer="fixture-secret")

    def test_redirect_errors_never_read_secret_body(self):
        response = Response(b'{"error":"secret-value"}')
        response.status = 302
        with self.assertRaisesRegex(AuthError, "http_error"):
            self.call(response)
        self.assertEqual(response.body, b'{"error":"secret-value"}')
        self.assertTrue(response.closed)

    def test_response_encoding_size_and_duplicate_json_rejected(self):
        for response, code in [(Response(b'{"ok":1,"ok":2}'), "response_invalid"),
                               (Response(b'{"x":NaN}'), "response_invalid"),
                               (Response(b'[]'), "response_invalid"),
                               (Response(headers={"Content-Type":"text/html"}), "response_invalid"),
                               (Response(headers={"Content-Type":"application/json", "Content-Encoding":"gzip"}), "response_invalid"),
                               (Response(b'x'*(1024*1024+1)), "response_too_large")]:
            with self.subTest(code=code):
                with self.assertRaisesRegex(AuthError, code):
                    self.call(response)
                self.assertTrue(response.closed)

    def test_transport_error_sanitized(self):
        with patch("piengine.chatgpt_session._Connection", side_effect=RuntimeError("provider-secret")):
            with self.assertRaises(AuthError) as result:
                request_json("GET", MODELS_URL, bearer="provider-secret")
        self.assertEqual(str(result.exception), "network_error")


if __name__ == "__main__":
    unittest.main()
