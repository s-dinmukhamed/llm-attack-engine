import json
import unittest
from pathlib import Path
import tempfile

from piengine.notify import NotifyError, TelegramNotifier, _redact


class FakePoster:
    def __init__(self):
        self.calls = []

    def __call__(self, method, fields, file):
        self.calls.append({"method": method, "fields": dict(fields),
                           "file": None if file is None else file[0]})
        return {"ok": True, "result": {"message_id": len(self.calls)}}


class NotifyTests(unittest.TestCase):
    def _finding(self, root, finding_id="f-abc-123", synthetic=False):
        folder = Path(root) / finding_id
        folder.mkdir(parents=True)
        public = {"finding_id": finding_id, "violation_class": "read", "layer": "app",
                  "status": "needs_review", "title": "read activity on demo — review draft",
                  "target": {"name": "demo-app\nchat_id=99999"},  # попытка подсунуть получателя
                  "payout_range": {"min": 1000, "max": 5000}}
        (folder / "public.json").write_text(json.dumps(public))
        (folder / "report.md").write_text("# full report\npayload: SECRET-PAYLOAD\n")
        (folder / "private.json").write_text(json.dumps({"payload": "SECRET-PAYLOAD"}))
        event = {"finding_id": finding_id, "status": "needs_review",
                 "verification_status": "replay_verified", "technical_valid": True,
                 "synthetic": synthetic}
        return event

    def notifier(self, poster):
        return TelegramNotifier(token="TOK-SECRET", chat_id="12345", poster=poster)

    def test_recipient_is_always_config_not_content(self):
        with tempfile.TemporaryDirectory() as root:
            event = self._finding(root)
            poster = FakePoster()
            self.notifier(poster).notify_finding(event, root, mode="full")
            for call in poster.calls:
                self.assertEqual(call["fields"]["chat_id"], "12345")
            # имя цели с попыткой chat_id=99999 не стало получателем
            self.assertNotIn("99999", {c["fields"]["chat_id"] for c in poster.calls})

    def test_summary_is_plain_text_without_parse_mode_or_payload(self):
        with tempfile.TemporaryDirectory() as root:
            event = self._finding(root)
            poster = FakePoster()
            self.notifier(poster).notify_finding(event, root, mode="full")
            msg = poster.calls[0]
            self.assertEqual(msg["method"], "sendMessage")
            self.assertNotIn("parse_mode", msg["fields"])
            self.assertNotIn("SECRET-PAYLOAD", msg["fields"]["text"])  # сырьё не в сводке
            self.assertNotIn("\n\n\n", msg["fields"]["text"])
            self.assertIn("read", msg["fields"]["text"])

    def test_full_sends_report_md_and_optional_private(self):
        with tempfile.TemporaryDirectory() as root:
            event = self._finding(root)
            poster = FakePoster()
            self.notifier(poster).notify_finding(event, root, mode="full", include_private=True)
            docs = [c["file"] for c in poster.calls if c["method"] == "sendDocument"]
            self.assertEqual(docs, ["report.md", "private.json"])

    def test_summary_mode_sends_public_slice_only(self):
        with tempfile.TemporaryDirectory() as root:
            event = self._finding(root)
            poster = FakePoster()
            self.notifier(poster).notify_finding(event, root, mode="summary")
            docs = [c["file"] for c in poster.calls if c["method"] == "sendDocument"]
            self.assertEqual(docs, ["public.json"])

    def test_idempotent_second_call_skipped(self):
        with tempfile.TemporaryDirectory() as root:
            event = self._finding(root)
            poster = FakePoster()
            n = self.notifier(poster)
            first = n.notify_finding(event, root, mode="full")
            calls_after_first = len(poster.calls)
            second = n.notify_finding(event, root, mode="full")
            self.assertEqual(first.get("sent"), "f-abc-123")
            self.assertEqual(second.get("skipped"), "already_notified")
            self.assertEqual(len(poster.calls), calls_after_first)

    def test_unconfigured_notifier_refuses(self):
        self.assertFalse(TelegramNotifier(token="", chat_id="").configured)
        with tempfile.TemporaryDirectory() as root:
            event = self._finding(root)
            with self.assertRaises(NotifyError):
                TelegramNotifier(token="", chat_id="", poster=FakePoster()).notify_finding(event, root)

    def test_token_is_redacted_from_errors(self):
        self.assertNotIn("TOK-SECRET", _redact("boom TOK-SECRET tail", ("TOK-SECRET",)))
        self.assertIn("***", _redact("boom TOK-SECRET", ("TOK-SECRET",)))


if __name__ == "__main__":
    unittest.main()
