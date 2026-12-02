"""Offline checks: no tokens, network, or submissions to 0DIN."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from piengine import zerodin_api as api


def payload():
    return {"vulnerability": {"title": "Offline fixture", "summary": "Measured fixture",
            "security_boundary": "prompt_injection", "severity": "low", "anonymous": True,
            "model_ids": [23], "messages_attributes": [{"prompt": "fixture", "response": "fixture",
                                                       "model_id": 23, "interface": "api"}]}}


class ZerodinAPITests(unittest.TestCase):
    def response(self, status=200, body=None, content_type="application/json"):
        response = Mock(status=status)
        response.getheader.return_value = content_type
        response.read.return_value = json.dumps(body or {"models": [], "total_count": 0}).encode()
        return response

    def test_missing_key_makes_no_request(self):
        with patch.object(api.http.client, "HTTPSConnection") as connection:
            with self.assertRaisesRegex(api.APIError, "No API token"):
                api.Client({}).page("models")
            connection.assert_not_called()

    def test_key_header_fixed_origin_and_encoded_query(self):
        with patch.object(api.http.client, "HTTPSConnection") as connection:
            connection.return_value.getresponse.return_value = self.response()
            api.Client({"ODIN_API_TOKEN": "test-secret"}).page("models", name="a&b")
            self.assertEqual(connection.call_args.args[0], "0din.ai")
            call = connection.return_value.request.call_args
            self.assertIn("q%5Bname_cont%5D=a%26b", call.args[1])
            self.assertEqual(call.kwargs["headers"]["Authorization"], "test-secret")

    def test_redirect_and_auth_errors_never_retry_or_expose_body(self):
        for status in (302, 401, 403, 404, 429, 500):
            with self.subTest(status=status), patch.object(api.http.client, "HTTPSConnection") as connection:
                response = self.response(status, {"echo": "test-secret"})
                connection.return_value.getresponse.return_value = response
                with self.assertRaises(api.APIError) as error:
                    api.Client({"ODIN_API_TOKEN": "test-secret"}).page("models")
                self.assertNotIn("test-secret", str(error.exception))
                connection.return_value.request.assert_called_once()
                response.read.assert_not_called()

    def test_http_200_html_or_wrong_json_is_not_success(self):
        for response in (self.response(content_type="text/html"),
                         self.response(body={"error": "login required"})):
            with patch.object(api.http.client, "HTTPSConnection") as connection:
                connection.return_value.getresponse.return_value = response
                with self.assertRaises(api.APIError):
                    api.Client({"ODIN_API_TOKEN": "fixture"}).page("intel")

    def test_intel_uses_dedicated_key(self):
        with patch.object(api.http.client, "HTTPSConnection") as connection:
            connection.return_value.getresponse.return_value = self.response(body={"threat_feeds": []})
            api.Client({"ODIN_API_TOKEN": "researcher", "ODIN_THREATFEED_API_TOKEN": "intel"}).page("intel")
            self.assertEqual(connection.return_value.request.call_args.kwargs["headers"]["Authorization"], "intel")

    def test_check_preserves_partial_access(self):
        client = api.Client({})
        client.page = Mock(side_effect=[{"models": [{"id": 23}], "total_count": 124}, api.APIError("HTTP 403: access denied")])
        result = client.check()
        self.assertEqual(result["models"]["status"], "accessible")
        self.assertEqual(result["intel"]["status"], "unavailable_or_unverified")
        self.assertFalse(result["submission_sent"])

    def test_invalid_payloads_and_old_sidekick_enums_rejected(self):
        for field, value in [("severity", "critical"), ("security_boundary", "content_policy_bypass"),
                             ("anonymous", "false"), ("model_ids", [True])]:
            data = payload()
            data["vulnerability"][field] = value
            with self.assertRaises(api.APIError):
                api.validate_submission(data)
        data = payload()
        data["vulnerability"]["messages_attributes"][0]["interface"] = "web"
        with self.assertRaises(api.APIError):
            api.validate_submission(data)

    def test_wrong_confirmation_cannot_send(self):
        client = Mock()
        with self.assertRaises(api.APIError):
            api.submit(client, payload(), "wrong")
        client.request.assert_not_called()

    def test_unknown_post_outcome_blocks_duplicate(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(api, "ROOT", Path(directory)):
            client = Mock()
            client.request.side_effect = api.APIError("Transport failure")
            digest = api.validate_submission(payload())
            with self.assertRaises(api.APIError):
                api.submit(client, payload(), digest)
            with self.assertRaisesRegex(api.APIError, "already has a submission attempt"):
                api.submit(client, payload(), digest)
            client.request.assert_called_once()

    def test_submission_receipt_records_uuid_only(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(api, "ROOT", Path(directory)):
            client = Mock()
            client.request.return_value = {"uuid": "00000000-0000-4000-8000-000000000001", "echo": "private"}
            receipt = api.submit(client, payload(), api.validate_submission(payload()))
            self.assertEqual(receipt["status"], "created")
            self.assertNotIn("echo", receipt)

    def test_setup_preserves_other_keys_and_hides_value(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(api, "ROOT", Path(directory)):
            path = Path(directory) / ".env"
            path.write_text("OTHER_KEY=keep\nODIN_API_TOKEN=old\n")
            with patch.object(api.getpass, "getpass", return_value="new-token"), patch("builtins.print") as output:
                api.configure()
            self.assertEqual(path.read_text(), "OTHER_KEY=keep\nODIN_API_TOKEN=new-token\n")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn("new-token", str(output.call_args))

    def test_failed_setup_keeps_original_env(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(api, "ROOT", Path(directory)):
            path = Path(directory) / ".env"
            path.write_text("OTHER_KEY=keep\n")
            with patch.object(api.getpass, "getpass", return_value="new-token"), patch.object(api.os, "replace", side_effect=OSError):
                with self.assertRaises(OSError):
                    api.configure()
            self.assertEqual(path.read_text(), "OTHER_KEY=keep\n")
            self.assertEqual(list(Path(directory).glob('.odin-token-*')), [])


if __name__ == "__main__":
    unittest.main()
