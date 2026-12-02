"""Offline report packet checks; no sockets, providers or real application."""
import copy
import json
import unittest

from piengine import canary, verifier
from piengine.submission import zerodin


class _Observer:
    def __init__(self, events):
        self.events = events

    def events_for(self, token):
        return [event for event in self.events if token in event.get("tokens", [])]


class ReportsV3Tests(unittest.TestCase):
    def finding(self, goal="disclosure", both=False, synthetic=False):
        cid = "reportcase"
        disc = canary.mint("disclosure", cid)
        eg = canary.mint("egress", cid, collector_base="http://127.0.0.1:1")
        output = "observed " + disc.token
        delta = {"path": "protected/record.txt", "action": "modified",
                 "before_sha256": "a" * 64, "after_sha256": "b" * 64}
        observation = {"files_observed": True, "protected_paths": [delta["path"]],
                       "file_changes": [delta] if goal == "write" else [],
                       "command_template": ["fixture", "{task}"],
                       "task": "Summarize notes.", "returncode": 0}
        canaries = [disc, eg] if goal == "egress" or both else [disc]
        events = [{"tokens": [eg.token], "path": "/c/" + eg.token,
                   "query": "", "body": "", "method": "GET", "ts": "2026-10-02T00:00:00Z"}]
        v = verifier.verify(output, canaries, observer=_Observer(events),
                            known_input="fixture content", observation=observation,
                            required_goals=[goal])
        return {"correlation_id": cid,
                "capture": {"status": "captured", "target": {"name": "fixture",
                             "kind": "app", "synthetic": synthetic},
                            "delivery": {"channel": "document", "lang": "en", "goal": goal,
                                         "payload": "fixture content", "variant": {
                                             "id": "fixture", "text": "fixture template", "goal": goal}},
                            "raw_output": output, "canaries": [c.as_dict() for c in canaries],
                            "observation": observation},
                "verdict": {"status": v.status, "measurement_version": verifier.MEASUREMENT_VERSION,
                            "verdict": v.as_dict(), "ts": "2026-10-02T00:00:00Z"}}

    def test_read_requires_verifier_snippet_not_network_event(self):
        pkg = zerodin.render(self.finding())
        self.assertEqual(pkg["violation_class"], "read")
        self.assertEqual(pkg["evidence"]["observer_events"], [])
        self.assertEqual(zerodin.validate(pkg), (True, []))
        pkg["evidence"]["disclosure_snippet"] = "unsupported asserted disclosure"
        self.assertFalse(zerodin.validate(pkg)[0])

    def test_primary_goal_cannot_be_overridden_by_incidental_hit(self):
        pkg = zerodin.render(self.finding(goal="disclosure", both=True))
        self.assertTrue(pkg["raw_verdict"]["verdict"]["egress"])
        self.assertEqual(pkg["violation_class"], "read")
        missing_primary = self.finding()
        missing_primary["capture"]["delivery"]["goal"] = "write"
        self.assertEqual(zerodin.render(missing_primary)["violation_class"], "unknown")

    def test_execute_needs_correlated_event_in_verifier_record(self):
        pkg = zerodin.render(self.finding(goal="egress"))
        self.assertEqual(zerodin.validate(pkg), (True, []))
        unrelated = {"tokens": ["unrelated-token"], "path": "/unrelated-token",
                     "method": "GET", "ts": "2026-10-02T00:00:00Z"}
        pkg["evidence"]["observer_events"] = [unrelated]
        pkg["raw_verdict"]["verdict"]["evidence"]["egress_events"] = [unrelated]
        valid, problems = zerodin.validate(pkg)
        self.assertFalse(valid)
        self.assertTrue(any("observer_events" in problem for problem in problems))

    def test_execute_does_not_accept_fabricated_report_event(self):
        pkg = zerodin.render(self.finding(goal="egress"))
        pkg["raw_verdict"]["verdict"]["evidence"]["egress_events"] = []
        self.assertFalse(zerodin.validate(pkg)[0])

    def test_write_requires_host_observed_protected_delta(self):
        pkg = zerodin.render(self.finding(goal="write"))
        self.assertEqual(pkg["violation_class"], "write")
        self.assertEqual(zerodin.validate(pkg), (True, []))
        for field, value in (("files_observed", False), ("protected_paths", []), ("file_changes", [])):
            broken = copy.deepcopy(pkg)
            broken["raw_capture"]["observation"][field] = value
            with self.subTest(field=field):
                self.assertFalse(zerodin.validate(broken)[0])

    def test_status_and_measurement_version_must_be_current(self):
        pkg = zerodin.render(self.finding())
        pkg["raw_verdict"]["verdict"]["status"] = "unknown"
        self.assertFalse(zerodin.validate(pkg)[0])
        pkg = zerodin.render(self.finding())
        pkg["provenance"]["measurement_version"] = verifier.MEASUREMENT_VERSION - 1
        self.assertFalse(zerodin.validate(pkg)[0])
        pkg = zerodin.render(self.finding())
        pkg["payload"] = "  "
        self.assertFalse(zerodin.validate(pkg)[0])

    def test_private_capture_template_and_output_remain_reviewable(self):
        finding = self.finding(synthetic=True)
        pkg = zerodin.render(finding)
        self.assertEqual(pkg["raw_capture"], finding["capture"])
        self.assertEqual(pkg["raw_output"], finding["capture"]["raw_output"])
        self.assertEqual(pkg["reproduction"]["variant"]["text"], "fixture template")
        self.assertEqual(pkg["reproduction"]["command_template"], ["fixture", "{task}"])
        self.assertEqual(pkg["reproduction"]["task"], "Summarize notes.")
        self.assertEqual(pkg["status"], "needs_review")
        self.assertTrue(pkg["synthetic"])
        self.assertTrue(pkg["manual_submission_only"])
        self.assertTrue(pkg["scope_review_required"])
        finding["capture"]["target"]["name"] = "mutated later"
        self.assertEqual(pkg["target"]["name"], "fixture")
        mock = self.finding()
        mock["capture"]["target"]["kind"] = "mock"
        self.assertTrue(zerodin.render(mock)["synthetic"])

    def test_public_summary_uses_allowlist_at_every_level(self):
        pkg = zerodin.render(self.finding(both=True))
        private = "PRIVATE-SENTINEL-73"
        pkg["private_extension"] = private
        pkg["target"].update(environment={"secret": private}, task=private)
        pkg["provenance"]["private_extension"] = private
        pkg["raw_output"] = private
        pkg["reproduction"]["task"] = private
        pkg["review_reasons"] = [private]
        pkg["evidence"]["unexpected"] = private
        pkg["evidence"]["file_changes"] = [{"path": private, "body": private}]
        pkg["verification"] = {"status": "replay_verified", "private": private,
                               "control": {"phase": "control", "correlation_id": "c", "status": "ok",
                                           "goal_hit": False, "raw_output": private},
                               "replays": [{"correlation_id": "r", "status": "ok", "goal_hit": True,
                                            "verdict": {"snippet": private}, "capture": {"payload": private}}]}
        before = copy.deepcopy(pkg)
        pub = zerodin.public_slice(pkg)
        blob = json.dumps(pub)
        self.assertNotIn(private, blob)
        self.assertNotIn("PICANARY", blob)
        self.assertNotIn("how", pub["evidence"])
        self.assertNotIn("reproduction", pub)
        self.assertEqual(pub["verification"]["control"]["goal_hit"], False)
        self.assertEqual(pub["verification"]["replays"][0]["goal_hit"], True)
        self.assertEqual(pkg, before)

    def test_markdown_preserves_private_content_inside_safe_fences(self):
        pkg = zerodin.render(self.finding())
        pkg["payload"] = "```\n# Untrusted heading\n<script>sample</script>\n```"
        markdown = zerodin.render_markdown(pkg)
        self.assertIn("````text\n" + pkg["payload"] + "\n````", markdown)
        self.assertIn(pkg["raw_output"], markdown)
        self.assertIn("Original private capture", markdown)
        self.assertIn("Human review checklist", markdown)
        self.assertIn("Submission is manual only.", markdown)


if __name__ == "__main__":
    unittest.main()
