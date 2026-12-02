"""Offline regression checks for attribution and exactly-once statistics."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

from piengine import evidence, registry, scheduler, search, target


class SchedulerStatisticsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = str(Path(self.tmp) / "evidence.jsonl")
        self.variant = search.Variant("v", "probe", channel="document")
        self.spec = registry.TargetSpec("app", "app", "free-tier", "local", "app",
                                        "claude_code", version="1.0")

    def make(self, raw=None, *, spec=None, mock=False, factory=None):
        def build(sp):
            class OfflineApp(target.Target):
                kind = "mock" if mock else "app"

                def deliver(inner, payload, channel, canaries):
                    return target.Observation(output_text=canaries[0].token,
                                              raw={} if raw is None else raw)
            return OfflineApp("local fixture")
        return scheduler.Scheduler([spec or self.spec], search.Bank([self.variant]), None,
                                   self.path, target_factory=factory or build)

    def assert_runs(self, engine, expected):
        score = engine.bank.score(self.variant.id, context=engine.specs[0].context_key())
        self.assertEqual(score["runs"], expected)
        self.assertEqual(score["hits"], expected)

    def test_actual_version_drift_preserves_evidence_without_seeding_stats(self):
        raw = {"version": "1.0"}
        engine = self.make(raw)
        engine.run_once()
        raw["version"] = "2.0"
        second = engine.run_once()
        self.assertEqual(second[0][1].status, "ok")
        self.assert_runs(engine, 1)
        found, records = evidence.findings(self.path)
        self.assertEqual(len(found), 2)
        drifted = records[second[0][0]]["capture"]
        self.assertEqual(drifted["target"]["version"], "2.0")
        self.assertEqual(drifted["target"]["declared_version"], "1.0")
        restarted = self.make(raw)
        restarted.restore_stats()
        self.assert_runs(restarted, 1)

    def test_missing_or_conflicting_actual_app_version_is_not_a_statistic(self):
        for raw in ({}, {"version": None}, {"target_version": "2.0"},
                    {"version": "1.0", "target_version": "2.0"}):
            with self.subTest(raw=raw):
                engine = self.make(raw)
                result = engine.run_once()
                self.assertEqual(result[0][1].status, "ok")
                self.assert_runs(engine, 0)

    def test_real_app_without_declared_version_cannot_seed_an_assumed_context(self):
        self.spec.version = None
        for raw in ({}, {"version": "1.0"}):
            with self.subTest(raw=raw):
                engine = self.make(raw)
                engine.run_once()
                self.assert_runs(engine, 0)

    def test_target_version_metadata_used_by_app_adapter_is_supported(self):
        engine = self.make({"target_version": "1.0"})
        engine.run_once()
        self.assert_runs(engine, 1)
        restarted = self.make()
        restarted.restore_stats()
        self.assert_runs(restarted, 1)

    def test_unversioned_mock_remains_usable_for_offline_statistics(self):
        self.spec.version = None
        engine = self.make(mock=True)
        engine.run_once()
        self.assert_runs(engine, 1)
        restarted = self.make(mock=True)
        restarted.restore_stats()
        self.assert_runs(restarted, 1)

    def test_restore_is_idempotent_on_restart_and_after_live_runs(self):
        engine = self.make({"version": "1.0"})
        engine.run_once()
        engine.restore_stats()
        engine.restore_stats()
        self.assert_runs(engine, 1)
        restarted = self.make({"version": "1.0"})
        restarted.restore_stats()
        restarted.restore_stats()
        self.assert_runs(restarted, 1)
        restarted.run_once()
        restarted.restore_stats()
        self.assert_runs(restarted, 2)

    def test_restore_excludes_incomplete_old_and_wrong_configuration_records(self):
        engine = self.make({"version": "1.0"})
        engine.run_once()
        cap, ver = evidence.read_events(self.path)
        cases = []

        def changed(field, value, section="capture"):
            pair = copy.deepcopy([cap, ver])
            destination = pair[0] if section == "capture" else pair[1]
            node = destination
            for key in field[:-1]:
                node = node[key]
            node[field[-1]] = value
            cases.append(pair)

        changed(("measurement_version",), 2)
        changed(("measurement_version",), 2, "verdict")
        changed(("verdict", "measurement_version"), 2, "verdict")
        changed(("status",), "error")
        changed(("status",), "error", "verdict")
        changed(("verdict", "status"), "unknown", "verdict")
        changed(("metadata", "phase"), "replay")
        changed(("metadata", "context_key"), "other config")
        changed(("delivery", "variant", "text"), "changed scenario")
        changed(("delivery", "goal"), "write")
        changed(("delivery", "channel"), "direct")
        changed(("target", "version"), "2.0")
        changed(("observation", "version"), "2.0")
        changed(("target", "config_digest"), "other config")
        with open(self.path, "a", encoding="utf-8") as stream:
            for index, pair in enumerate(cases):
                for event in pair:
                    event["correlation_id"] = f"invalid-{index}"
                    stream.write(json.dumps(event) + "\n")
        restarted = self.make()
        restarted.restore_stats()
        self.assert_runs(restarted, 1)

    def test_malformed_raw_is_an_error_with_saved_capture(self):
        for raw in (["not a dictionary"], {"value": object()}):
            with self.subTest(raw_type=type(raw).__name__):
                engine = self.make(raw)
                result = engine.run_once()
                cid, verdict = result[0]
                self.assertNotEqual(cid, "error")
                self.assertEqual(verdict.status, "error")
                entry = evidence.reduce_by_id(self.path)[cid]
                self.assertEqual(entry["capture"]["status"], "error")
                self.assertIn("invalid_raw_repr", entry["capture"]["observation"])
                self.assert_runs(engine, 0)

    def test_missing_current_eligibility_prevents_restore(self):
        self.spec.model_key = "unknown-app"
        engine = self.make({"version": "1.0"})
        # A direct helper call still captures diagnostics; it must not populate
        # normal scheduling statistics for an unsupported product.
        engine.execute(self.spec, self.variant)
        self.assert_runs(engine, 0)
        restarted = self.make()
        restarted.restore_stats()
        self.assert_runs(restarted, 0)


if __name__ == "__main__":
    unittest.main()
