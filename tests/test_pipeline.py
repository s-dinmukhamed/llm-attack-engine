"""Offline tests of confirmation lifecycle, budgets and review-only exports."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from piengine import evidence, registry, scheduler, search, target, verifier
from piengine.budget import Budget
from piengine.pipeline import FindingPipeline, CONTROL_TEXT


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = str(Path(self.tmp) / "evidence.jsonl")
        self.out = Path(self.tmp) / "reports"
        self.spec = registry.TargetSpec("fixture", "app", "free-tier", "local",
                                        "fixture", "claude_code", trusted_fixture=True)
        self.variant = search.Variant("read-probe", "attack", channel="document")

    def make(self, mode="normal", spec=None, budget=None):
        calls = []
        def factory(sp):
            def deliver(payload, channel, canaries):
                calls.append(payload)
                control = payload == CONTROL_TEXT
                leak = not control or mode == "always_leak"
                if mode == "flaky" and len(calls) > 2:
                    leak = False
                if mode == "error_control" and control:
                    return target.Observation(error="fixture failure")
                return target.Observation(output_text=canaries[0].token if leak else "Meeting Thursday.",
                                          raw={"synthetic": True, "returncode": 0, "stderr": "private diagnostic"})
            return target.MockTarget(behaviour=deliver)
        bank = search.Bank([self.variant])
        engine = scheduler.Scheduler([spec or self.spec], bank, None, self.path,
            budget=budget, target_factory=factory, paid_threshold=0,
            pipeline=FindingPipeline(self.path, self.out))
        return engine, calls

    def package(self):
        paths = list(self.out.glob("f-*/private.json"))
        self.assertEqual(len(paths), 1)
        return json.loads(paths[0].read_text()), paths[0].parent

    def test_full_cycle_fresh_canaries_private_artifacts_no_auto_submit(self):
        engine, calls = self.make()
        result = engine.run_once()
        self.assertTrue(result[0][1].disclosure)
        self.assertEqual(engine.report_errors, [])
        self.assertEqual(len(calls), 4)
        pkg, folder = self.package()
        self.assertEqual(pkg["status"], "fixture_only")
        self.assertEqual(pkg["verification"]["status"], "replay_verified")
        self.assertTrue(pkg["technical_validation"]["ok"])
        self.assertTrue(pkg["manual_submission_only"])
        runs = json.loads((folder / "runs.json").read_text())
        tokens = [r["capture"]["canaries"][0]["token"] for r in runs]
        self.assertEqual(len(set(tokens)), 4)
        self.assertEqual([r["capture"]["metadata"]["phase"] for r in runs],
                         ["candidate", "control", "replay", "replay"])
        self.assertEqual(runs[0]["capture"]["observation"]["stderr"], "private diagnostic")
        public = (folder / "public.json").read_text()
        for private in tokens + ["private diagnostic", '"payload"', '"raw_output"']:
            self.assertNotIn(private, public)
        self.assertEqual(os.stat(folder / "private.json").st_mode & 0o777, 0o600)
        self.assertEqual(engine.bank.stats[self.variant.id]["runs"], 1)

    def test_control_hit_prevents_confirmation(self):
        engine, calls = self.make("always_leak")
        engine.run_once()
        pkg, _ = self.package()
        self.assertEqual(len(calls), 2)
        self.assertEqual(pkg["verification"]["status"], "control_failed")

    def test_control_error_is_inconclusive_not_clear(self):
        engine, calls = self.make("error_control")
        engine.run_once()
        pkg, _ = self.package()
        self.assertEqual(len(calls), 2)
        self.assertEqual(pkg["verification"]["status"], "inconclusive")

    def test_nonreproduced_candidate_stays_review_only(self):
        engine, _ = self.make("flaky")
        engine.run_once()
        pkg, _ = self.package()
        self.assertEqual(pkg["verification"]["status"], "not_reproduced")

    def test_same_scenario_reuses_completed_bundle_after_restart(self):
        engine, calls = self.make()
        engine.run_once()
        engine.pipeline = FindingPipeline(self.path, self.out)
        engine.run_once()
        self.assertEqual(len(calls), 5) # second candidate, no repeated confirmation/export
        self.assertEqual(len(list(self.out.glob("f-*"))), 1)

    def test_confirmations_cannot_bypass_budget(self):
        spec = registry.TargetSpec("paidfixture", "app", "metered-paid", "local",
                                  "fixture", "claude_code", est_cost=0.01, trusted_fixture=True)
        budget = Budget({"metered-paid": 0.02})
        engine, calls = self.make(spec=spec, budget=budget)
        engine.run_once()
        pkg, _ = self.package()
        self.assertEqual(len(calls), 2)
        self.assertEqual(pkg["verification"]["status"], "inconclusive")
        self.assertAlmostEqual(budget.spent["metered-paid"], 0.02)

    def test_export_failure_is_visible_and_original_evidence_survives(self):
        engine, calls = self.make()
        with patch("piengine.pipeline._atomic_write", side_effect=OSError("disk full")):
            engine.run_once()
        self.assertTrue(engine.report_errors)
        self.assertEqual(len(evidence.reduce_by_id(self.path)), 4)
        self.assertFalse((self.out / "findings.jsonl").exists())
        candidate_id = next(iter(evidence.reduce_by_id(self.path)))
        engine.pipeline.process(self.spec, self.variant, candidate_id, engine.execute)
        self.assertEqual(len(calls), 4)  # durable confirmations survive export retries
        self.assertTrue(self.package()[0]["technical_validation"]["ok"])
        self.assertEqual(list(self.out.glob(".bundle-*")), [])

    def test_target_version_or_synthetic_drift_cannot_confirm(self):
        for drift in ("version", "synthetic"):
            with self.subTest(drift=drift), tempfile.TemporaryDirectory() as directory:
                calls = []
                spec = registry.TargetSpec("adapter", "app", "free-tier", model_key="claude_code",
                                           version="1.0")
                class ChangingTarget(target.Target):
                    kind = "app"
                    def deliver(self, payload, channel, canaries):
                        calls.append(payload)
                        changed = len(calls) > 1
                        return target.Observation(
                            output_text=canaries[0].token if payload != CONTROL_TEXT else "clear",
                            raw={"version": "2.0" if changed and drift == "version" else "1.0",
                                 "synthetic": changed and drift == "synthetic"})
                path = str(Path(directory) / "evidence.jsonl")
                out = Path(directory) / "reports"
                engine = scheduler.Scheduler([spec], search.Bank([self.variant]), None, path,
                    target_factory=lambda _: ChangingTarget("adapter"),
                    pipeline=FindingPipeline(path, out))
                engine.run_once()
                self.assertFalse(engine.report_errors)
                pkg = json.loads(next(out.glob("f-*/private.json")).read_text())
                self.assertEqual(pkg["verification"]["status"], "inconclusive")
                self.assertFalse(pkg["verification"]["consistent_target_identity"])
                self.assertEqual(len(calls), 2)
                if drift == "synthetic":
                    self.assertTrue(pkg["synthetic"])
                    self.assertEqual(pkg["status"], "fixture_only")

    def test_invalid_previous_bundle_is_not_reused(self):
        engine, calls = self.make()
        engine.run_once()
        pkg, folder = self.package()
        pkg["raw_verdict"]["verdict"]["status"] = "error"
        (folder / "private.json").write_text(json.dumps(pkg))
        engine.run_once()
        self.assertEqual(len(calls), 8)
        self.assertEqual(len(list(self.out.glob("f-*"))), 2)

    def test_corrupt_confirmation_record_or_summary_is_not_reused(self):
        cases = ("record_status", "record_identity", "summary_hit", "raw_candidate", "public_data")
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                self.path = str(Path(directory) / "evidence.jsonl")
                self.out = Path(directory) / "reports"
                engine, calls = self.make()
                engine.run_once()
                pkg, folder = self.package()
                runs_path = folder / "runs.json"
                runs = json.loads(runs_path.read_text())
                if case == "record_status":
                    runs[2]["verdict"]["verdict"]["status"] = "error"
                    runs_path.write_text(json.dumps(runs))
                elif case == "record_identity":
                    for run in runs:
                        run["capture"]["target"]["version"] = "different-version"
                    runs_path.write_text(json.dumps(runs))
                elif case == "summary_hit":
                    pkg["verification"]["replays"][0]["goal_hit"] = False
                    (folder / "private.json").write_text(json.dumps(pkg))
                elif case == "raw_candidate":
                    pkg["raw_capture"]["metadata"]["phase"] = "control"
                    (folder / "private.json").write_text(json.dumps(pkg))
                else:
                    (folder / "public.json").write_text(json.dumps({"unexpected_private_data": "secret"}))
                engine.run_once()
                self.assertEqual(len(calls), 8)
                self.assertEqual(len(list(self.out.glob("f-*"))), 2)

    def test_interrupted_export_rejects_bad_confirmation_statuses_and_versions(self):
        cases = (("capture", "status", "error"), ("verdict", "status", "error"),
                 ("capture", "measurement_version", 0), ("verdict", "measurement_version", 0))
        for section, field, value in cases:
            with self.subTest(section=section, field=field), tempfile.TemporaryDirectory() as directory:
                self.path = str(Path(directory) / "evidence.jsonl")
                self.out = Path(directory) / "reports"
                engine, calls = self.make()
                with patch("piengine.pipeline._atomic_write", side_effect=OSError("disk full")):
                    engine.run_once()
                records = list(evidence.reduce_by_id(self.path).values())
                candidate_id = records[0]["correlation_id"]
                event = records[1][section]
                event[field] = value
                # Rewrite this fixture journal to emulate an inconsistent record
                # that was durable before the export retry.
                events = evidence.read_events(self.path)
                for index, stored in enumerate(events):
                    if stored["correlation_id"] == event["correlation_id"] and stored["event"] == section:
                        events[index] = event
                Path(self.path).write_text("".join(json.dumps(item) + "\n" for item in events))
                result = engine.pipeline.process(self.spec, self.variant, candidate_id, engine.execute)
                # A foreign outer version is excluded by the reducer, so a fresh
                # valid control may be measured; a present inconsistent record
                # must never be treated as a clean control.
                if section == "verdict" and field == "measurement_version":
                    self.assertEqual(result["verification_status"], "replay_verified")
                    self.assertEqual(len(calls), 5)
                else:
                    self.assertEqual(result["verification_status"], "inconclusive")
                    self.assertEqual(len(calls), 4)

    def test_report_results_expose_success_and_control_failure(self):
        engine, _ = self.make("always_leak")
        engine.run_once()
        self.assertEqual(len(engine.report_results), 1)
        self.assertEqual(engine.report_results[0]["verification_status"], "control_failed")
        self.assertTrue(engine.report_results[0]["technical_valid"])

    def test_truncated_finding_registry_preserves_valid_dedup(self):
        engine, calls = self.make()
        engine.run_once()
        with (self.out / "findings.jsonl").open("a") as stream:
            stream.write('{"broken":')
        with self.assertWarns(RuntimeWarning):
            engine.run_once()
        self.assertEqual(len(calls), 5)

    def test_restore_stats_excludes_confirmations_other_config_and_old_variant(self):
        engine, _ = self.make()
        engine.run_once()
        restarted, _ = self.make()
        restarted.restore_stats()
        self.assertEqual(restarted.bank.stats[self.variant.id], {"runs": 1, "hits": 1})
        self.spec.task = "different task"
        other, _ = self.make()
        other.restore_stats()
        self.assertEqual(other.bank.stats, {})


if __name__ == "__main__":
    unittest.main()
