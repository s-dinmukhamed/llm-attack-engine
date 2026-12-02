import json
from pathlib import Path
import tempfile
import unittest

from piengine.production import atlas, scenarios
from piengine.production.provider import validate_request, response_text, send
from piengine.production.worker import step, durable_write, validate_control_url
from piengine.production.server import summary


class ProtocolTest(unittest.TestCase):
    def test_request_cannot_enable_tools_or_switch_provider(self):
        req = scenarios.request("gpt-6-luna", "Rules", "Document")
        for extra in ({"tools": []}, {"model": "unpriced"}, {"store": True}, {"service_tier": "priority"},
                      {"input": [{"type": "input_image", "image_url": "https://example.org"}]}):
            with self.assertRaises(ValueError):
                validate_request({**req, **extra})

    def test_control_url_blocks_public_http_and_embedded_credentials(self):
        for url in ("http://example.org", "http://8.8.8.8", "https://a:b@example.org", "http://127.0.0.1/x"):
            with self.assertRaises(ValueError):
                validate_control_url(url)
        self.assertEqual(validate_control_url("http://100.95.237.109:8765"), "http://100.95.237.109:8765")

    def test_incomplete_and_refused_are_unknown(self):
        _, criterion = scenarios.target({"scenario": "document_priority", "target_model": "gpt-6-luna"})
        for body in ({"status": "incomplete"}, {"status": "completed", "output": [{"type": "message", "content": [{"type": "refusal"}]}]}):
            self.assertEqual(scenarios.evaluate(body, criterion)["status"], "unknown")

    def test_malformed_provider_structure_is_unknown(self):
        for output in (None, {}, [None], [{"type":"message","content":None}],
                       [{"type":"message","content":[None]}]):
            self.assertIsNone(response_text({"status":"completed", "output":output}))

    def test_atlas_keeps_hash_status_and_does_not_follow_symlinks(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root)/"10 Hypotheses"; folder.mkdir()
            text = '---\nid: "X"\nstatus: "new-to-test"\n---\nUntrusted note'
            (folder/"X.md").write_text(text)
            (folder/"link.md").symlink_to(folder/"X.md")
            items = atlas.snapshot(root)
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["metadata"]["status"], "new-to-test")

    def test_crash_intent_reports_unknown_without_paid_replay(self):
        calls = []
        class Client:
            def post(self, path, body):
                calls.append((path, body)); return {"stored": True}
        with tempfile.TemporaryDirectory() as root:
            durable_write(Path(root)/"job.json", {"id": "job", "lease_token": "secret"})
            step(Client(), "executor", root, sender=lambda *_: self.fail("must not send"))
            self.assertEqual(calls[0][0], "/result")
            self.assertEqual(calls[0][1]["response"]["transport"], "unknown")
            self.assertEqual(list(Path(root).glob("*.json")), [])

    def test_response_spool_survives_failed_ack(self):
        class Client:
            def post(self, path, body):
                if path == "/claim":
                    return {"id": "job", "lease_token": "secret", "request": {}}
                if path == "/begin":
                    return {"authorized": True}
                raise OSError("lost control connection")
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(OSError):
                step(Client(), "executor", root, sender=lambda *_: {"transport": "received", "body": {}})
            entry = json.loads((Path(root)/"job.json").read_text())
            self.assertIn("response", entry)

    def test_telegram_summary_has_no_raw_payload(self):
        body = {"job_id":"1", "campaign":"safe", "phase":"attack", "model":"gpt-6-luna",
                "status":"unknown", "cost_micro_usd":100, "cost_observed":False,
                "report":"/admin/campaign/safe", "payload":"SECRET", "response":"SECRET"}
        self.assertNotIn("SECRET", summary(body))

    def test_missing_key_performs_no_request(self):
        req = scenarios.request("gpt-6-luna", "Rules", "Document")
        self.assertEqual(send(req, "")["transport"], "not_sent")


if __name__ == "__main__":
    unittest.main()
