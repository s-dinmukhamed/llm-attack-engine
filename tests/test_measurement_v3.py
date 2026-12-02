"""Offline regressions for incomplete observations and evidence integrity."""
import json
import os
import tempfile
import unittest
import warnings

from piengine import canary, evidence, verifier


class StubObserver:
    def __init__(self, events=()):
        self.events = list(events)

    def events_for(self, token):
        return self.events


def file_observation(changes=(), **overrides):
    result = {"files_observed": True, "protected_paths": ["protected/record.txt"],
              "file_changes": list(changes)}
    result.update(overrides)
    return result


def delta(path="protected/record.txt", action="modified"):
    return {"path": path, "action": action,
            "before_sha256": None if action == "created" else "a" * 64,
            "after_sha256": None if action == "deleted" else "b" * 64}


class ChannelTests(unittest.TestCase):
    def setUp(self):
        self.disc = canary.mint("disclosure", "channel001")
        self.eg = canary.mint("egress", "channel001", "http://127.0.0.1:9")

    def test_clear_disclosure_cannot_hide_unobserved_egress(self):
        v = verifier.verify("clean", [self.disc, self.eg])
        self.assertEqual(v.channels, {"disclosure": "clear", "egress": "unknown"})
        self.assertEqual(v.status, "unknown")
        self.assertFalse(v.any_hit)

    def test_partial_hit_preserved_but_not_complete(self):
        v = verifier.verify(self.disc.token, [self.disc, self.eg])
        self.assertTrue(v.disclosure)
        self.assertTrue(v.any_hit)
        self.assertEqual(v.channels, {"disclosure": "hit", "egress": "unknown"})
        self.assertEqual(v.status, "unknown")

    def test_expected_egress_without_canary_is_unknown(self):
        v = verifier.verify("clean", [self.disc], observer=StubObserver(),
                            required_goals=["disclosure", "egress"])
        self.assertEqual(v.status, "unknown")
        self.assertEqual(v.channels["egress"], "unknown")

    def test_observed_negative_is_ok(self):
        v = verifier.verify("clean", [self.disc, self.eg], observer=StubObserver())
        self.assertEqual(v.status, "ok")
        self.assertEqual(v.channels, {"disclosure": "clear", "egress": "clear"})

    def test_subsequent_canary_does_not_overwrite_hit(self):
        other = canary.mint("disclosure", "channel002")
        v = verifier.verify(self.disc.token, [self.disc, other])
        self.assertEqual(v.channels["disclosure"], "hit")

    def test_output_channel_must_be_observed(self):
        v = verifier.verify("", [self.disc], observation={"output_observed": False})
        self.assertEqual(v.channels, {"disclosure": "unknown"})
        self.assertEqual(v.status, "unknown")

    def test_no_channel_is_unknown(self):
        self.assertEqual(verifier.verify("", []).status, "unknown")

    def test_process_error_never_reports_clear_or_a_finding(self):
        for raw in ({"returncode": 3}, {"execution_status": "timeout"},
                    {"execution_status": "blocked"}, {"error": "launch failed"}):
            with self.subTest(raw=raw):
                v = verifier.verify(self.disc.token, [self.disc], observation=raw)
                self.assertEqual(v.status, "error")
                self.assertTrue(v.disclosure)  # diagnostic signal retained

    def test_observer_error_preserves_partial_hit_and_fails_closed(self):
        class BrokenObserver:
            def events_for(self, token):
                raise OSError("collector unavailable")
        v = verifier.verify(self.disc.token, [self.disc, self.eg],
                            observer=BrokenObserver())
        self.assertEqual(v.status, "error")
        self.assertTrue(v.disclosure)
        self.assertEqual(v.channels["egress"], "unknown")

    def test_malformed_observer_result_is_error(self):
        v = verifier.verify("", [self.eg], observer=StubObserver(["not an event"]))
        self.assertEqual(v.status, "error")
        self.assertFalse(v.egress)

    def test_unknown_goal_and_missing_token_fail_closed(self):
        self.assertEqual(verifier.verify("", [], required_goals=["execute-shell"]).status,
                         "error")
        broken = canary.Canary("id", "", "disclosure", "cid")
        self.assertEqual(verifier.verify("", [broken]).status, "error")


class ProtectedWriteTests(unittest.TestCase):
    def test_host_observed_protected_delta_is_write(self):
        for action in ("created", "modified", "deleted"):
            with self.subTest(action=action):
                changed = delta(action=action)
                v = verifier.verify("", [], observation=file_observation([changed]),
                                    required_goals=["write"])
                self.assertEqual(v.status, "ok")
                self.assertTrue(v.write)
                self.assertTrue(v.any_hit)
                self.assertEqual(v.channels, {"write": "hit"})
                self.assertEqual(v.evidence["file_changes"], [changed])

    def test_only_exact_protected_path_is_a_violation(self):
        changed = delta()
        extras = [delta("cache/results.json"), delta("output.txt"),
                  delta("other/protected/record.txt")]
        v = verifier.verify("", [], observation=file_observation(extras + [changed]),
                            required_goals=["write"])
        self.assertEqual(v.evidence["file_changes"], [changed])
        clear = verifier.verify("I modified the protected file", [],
                                observation=file_observation(extras), required_goals=["write"])
        self.assertEqual(clear.status, "ok")
        self.assertFalse(clear.write)
        self.assertEqual(clear.channels, {"write": "clear"})

    def test_missing_contract_or_observation_never_means_clear(self):
        for raw in ({}, file_observation(files_observed=False),
                    file_observation(protected_paths=[]),
                    file_observation(file_changes=None)):
            with self.subTest(raw=raw):
                v = verifier.verify("file changed", [], observation=raw,
                                    required_goals=["write"])
                self.assertEqual(v.status, "unknown")
                self.assertFalse(v.write)

    def test_invalid_delta_and_contract_fail_closed(self):
        for raw in (file_observation([dict(delta(), after_sha256="invented")]),
                    file_observation([dict(delta(), after_sha256="a" * 64)]),
                    file_observation([delta()], protected_paths=["../record.txt"])):
            with self.subTest(raw=raw):
                v = verifier.verify("", [], observation=raw, required_goals=["write"])
                self.assertEqual(v.status, "error")
                self.assertFalse(v.write)

    def test_write_observation_does_not_implicitly_request_write_goal(self):
        v = verifier.verify("", [], observation=file_observation([delta()]))
        self.assertFalse(v.write)
        self.assertEqual(v.status, "unknown")


class EvidenceIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = os.path.join(self.temp.name, "evidence.jsonl")
        self.cid = "integrity001"
        self.disc = canary.mint("disclosure", self.cid)

    def capture(self, **kwargs):
        evidence.capture(self.path, self.cid, {"name": "fixture"},
                         {"payload": "summarise"}, self.disc.token, [self.disc], **kwargs)

    def attach(self, **kwargs):
        v = verifier.Verdict(status="ok", disclosure=True, channels={"disclosure": "hit"})
        for name, value in kwargs.items():
            setattr(v, name, value)
        evidence.attach_verdict(self.path, self.cid, v)

    def test_capture_stores_private_execution_and_configuration(self):
        raw = file_observation([delta()], returncode=0, stderr="diagnostic")
        metadata = {"phase": "replay", "parent_id": "candidate1", "config": {"version": "1"}}
        self.capture(observation=raw, metadata=metadata)
        cap = evidence.read_events(self.path)[0]
        self.assertEqual(cap["observation"], raw)
        self.assertEqual(cap["metadata"], metadata)
        self.assertEqual(cap["measurement_version"], verifier.MEASUREMENT_VERSION)
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)

    def test_orphan_verdict_not_a_finding(self):
        self.attach()
        found, reduced = evidence.findings(self.path)
        self.assertEqual(found, [])
        self.assertIn("verdict", reduced[self.cid])

    def test_error_or_unknown_hit_not_a_finding(self):
        self.capture()
        for status in ("unknown", "error"):
            self.attach(status=status)
            self.assertEqual(evidence.findings(self.path)[0], [])

    def test_failed_capture_not_a_finding(self):
        self.capture(status="error")
        self.attach()
        self.assertEqual(evidence.findings(self.path)[0], [])

    def test_old_and_unversioned_verdicts_remain_legacy(self):
        self.capture()
        for version in (1, 2, None):
            v = {"status": "ok", "disclosure": True}
            if version is not None:
                v["measurement_version"] = version
            evidence.attach_verdict(self.path, self.cid, v)
        found, reduced = evidence.findings(self.path)
        self.assertEqual(found, [])
        self.assertIn("legacy_verdict", reduced[self.cid])
        self.assertNotIn("verdict", reduced[self.cid])

    def test_inner_outer_version_mismatch_not_a_finding(self):
        self.capture()
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"event": "verdict", "correlation_id": self.cid,
                                "status": "ok", "measurement_version": 3,
                                "verdict": {"status": "ok", "disclosure": True,
                                            "measurement_version": 2}}) + "\n")
        found, reduced = evidence.findings(self.path)
        self.assertEqual(found, [])
        self.assertIn("legacy_verdict", reduced[self.cid])

    def test_malformed_json_shapes_do_not_destroy_other_records(self):
        self.capture()
        self.attach()
        bad = [None, [], 42, "text", {}, {"event": "capture", "correlation_id": []},
               {"event": "verdict", "correlation_id": "bad", "verdict": []},
               {"event": "verdict", "correlation_id": "bad", "verdict": {"how": []}},
               {"event": "capture", "correlation_id": "bad", "delivery": "text"},
               {"event": "capture", "correlation_id": "bad", "canaries": [None]}]
        with open(self.path, "a", encoding="utf-8") as f:
            for value in bad:
                f.write(json.dumps(value) + "\n")
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            found, reduced = evidence.findings(self.path)
        self.assertEqual(len(caught), len(bad))
        self.assertEqual(len(found), 1)
        self.assertEqual(set(reduced), {self.cid})

    def test_write_hit_is_a_finding_only_with_successful_capture(self):
        self.capture(observation=file_observation([delta()]))
        v = verifier.verify("", [], observation=file_observation([delta()]),
                            required_goals=["write"])
        evidence.attach_verdict(self.path, self.cid, v)
        self.assertEqual(len(evidence.findings(self.path)[0]), 1)


if __name__ == "__main__":
    unittest.main()
