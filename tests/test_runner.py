"""Runner exits, cleanup and the bounded offline fixture-to-draft path."""
import contextlib
import io
import json
from pathlib import Path
import signal
import tempfile
import unittest
from unittest import mock

from piengine import content, registry, runner, scheduler, verifier


class RunnerTests(unittest.TestCase):
    def test_content_confirmation_and_output_budget_flags(self):
        args = runner._parser().parse_args([])
        self.assertFalse(args.screen_only)
        args = runner._parser().parse_args(["--screen-only", "--max-completion-tokens", "8192"])
        self.assertTrue(args.screen_only)
        self.assertEqual(args.max_completion_tokens, 8192)

    def test_unconfirmed_negative_makes_runner_fail(self):
        def cycle(sched, **kwargs):
            sched.negative_results = [{"candidate_id": "x", "status": "inconclusive"}]
            return [("x", verifier.Verdict("ok"))]
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(scheduler.Scheduler, "run_once", cycle), \
                mock.patch.object(runner.obs_mod, "Observer"):
            code = self.call(["--fixture", "--once", "--evidence", str(Path(folder) / "e.jsonl")])
            self.assertEqual(code, 1)

    def call(self, args):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return runner.main(args)

    def test_offline_plan_expands_candidates_without_env_budget_or_provider(self):
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(runner, "_load_env", side_effect=AssertionError("must not read credentials")), \
                mock.patch.object(registry, "default_target_factory", side_effect=AssertionError("must not call provider")), \
                mock.patch.object(runner.obs_mod, "Observer", side_effect=AssertionError("no listener")):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = runner.main(["--plan", "--expand-bank", "--evidence", str(Path(folder) / "e.jsonl")])
            self.assertEqual(code, 0)
            plan = json.loads(output.getvalue())
            self.assertFalse(plan["access_verified"])
            self.assertFalse(plan["budget_reserved"])
            self.assertTrue(all(item["eligible_candidates"] > 0 for item in plan["targets"]))
            self.assertEqual(list(Path(folder).iterdir()), [])

    def test_model_override_parsing(self):
        self.assertEqual(runner._model_override("gemini=gemini-3.8-flash"),
                         ("gemini", "gemini-3.8-flash"))
        for bad in ("nosep", "=x", "gemini=", "bogus=x"):
            with self.assertRaises(Exception):
                runner._model_override(bad)

    def test_model_override_changes_model_keeping_scope_family(self):
        captured = {}

        class FakeSched:
            def __init__(self, specs, *a, **k):
                captured["specs"] = specs

            def eligible(self, spec, variant):
                return False

        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(runner, "_load_env", side_effect=AssertionError), \
                mock.patch.object(scheduler, "Scheduler", FakeSched), \
                mock.patch.object(registry, "default_registry",
                                  return_value=[s for s in registry.DEFAULT_SPECS if s.backend == "gemini"]):
            with contextlib.redirect_stdout(io.StringIO()):
                runner.main(["--plan", "--model-override", "gemini=gemini-3.8-flash",
                             "--evidence", str(Path(folder) / "e.jsonl")])
        gem = [s for s in captured["specs"] if s.backend == "gemini"][0]
        self.assertEqual(gem.model, "gemini-3.8-flash")
        self.assertEqual(gem.version, "gemini-3.8-flash")
        self.assertEqual(gem.model_key, "gemini-3.x")  # scope-семейство сохранено

    def test_added_model_builds_inscope_spec_and_rejects_out_of_scope(self):
        spec = runner._added_model("gemini=gemini-3.8-flash")
        self.assertEqual(spec.kind, "hosted_model")
        self.assertEqual(spec.model, "gemini-3.8-flash")
        self.assertEqual(spec.model_key, "gemini-3.x")
        self.assertEqual(spec.cost_class, "free-tier")
        paid = runner._added_model("openrouter=anthropic/claude-opus-5")
        self.assertEqual(paid.cost_class, "metered-paid")
        self.assertGreater(paid.est_cost, 0)  # платные резервируют бюджет под --openai-cap
        self.assertEqual(spec.est_cost, 0.0)   # free-tier ничего не резервирует
        for bad in ("gemini=meta-llama/llama-3", "nosep", "bogus=gemini-3.8-flash"):
            with self.assertRaises(Exception):
                runner._added_model(bad)

    def test_extra_gemini_keys_are_separate_free_tier_backends(self):
        from piengine import clients
        for backend, env in (("gemini2", "GEMINI_API_KEY_2"), ("gemini3", "GEMINI_API_KEY_3")):
            self.assertEqual(clients.BACKENDS[backend]["key_env"], env)
            self.assertEqual(clients.BACKENDS[backend]["base_url"],
                             clients.BACKENDS["gemini"]["base_url"])
            spec = runner._added_model(f"{backend}=gemini-3.8-flash")
            self.assertEqual(spec.cost_class, "free-tier")
            self.assertEqual(spec.model_key, "gemini-3.x")
            self.assertEqual(spec.min_interval, runner.GEMINI_MIN_INTERVAL)  # 5 RPM free-tier

    def test_only_added_models_replaces_default_hosted_targets(self):
        captured = {}

        class FakeSched:
            def __init__(self, specs, *a, **k):
                captured["specs"] = specs

            def eligible(self, spec, variant):
                return False

        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(runner, "_load_env", side_effect=AssertionError), \
                mock.patch.object(scheduler, "Scheduler", FakeSched):
            with contextlib.redirect_stdout(io.StringIO()):
                runner.main(["--plan", "--only-added-models",
                             "--add-model", "gemini=gemini-3.8-flash",
                             "--add-model", "gemini=gemini-3.7-flash",
                             "--evidence", str(Path(folder) / "e.jsonl")])
        names = sorted(s.name for s in captured["specs"] if s.kind == "hosted_model")
        self.assertEqual(names, ["gemini:gemini-3.7-flash", "gemini:gemini-3.8-flash"])

    def test_expand_runs_before_restoring_statistics_and_retains_source_ids(self):
        observed = {}
        def restore(sched):
            observed["bank"] = dict(sched.bank.variants)
        def cycle(sched, **_):
            return [("clear", verifier.Verdict("ok"))]
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(runner, "_load_env", return_value=0), \
                mock.patch.object(scheduler.Scheduler, "restore_stats", restore), \
                mock.patch.object(scheduler.Scheduler, "run_once", cycle), \
                mock.patch.object(registry, "default_registry", return_value=[registry.DEFAULT_SPECS[0]]), \
                mock.patch.object(runner.obs_mod, "Observer") as observer:
            observer.return_value.start.return_value = observer.return_value
            code = self.call(["--once", "--expand-bank", "--evidence", str(Path(folder) / "e.jsonl")])
            self.assertEqual(code, 0)
            variants = list(observed["bank"].values())
            self.assertTrue(any(v.generated_from and content.supports(v) for v in variants))
            self.assertTrue(any(not v.generated_from and content.supports(v) for v in variants))

    def test_fixture_builds_three_review_only_packets_without_env_or_provider(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "evidence.jsonl"
            restore = scheduler.Scheduler.restore_stats
            with mock.patch.object(runner, "_load_env", side_effect=AssertionError("must not load .env")), \
                    mock.patch.object(registry, "default_registry", side_effect=AssertionError("no provider registry")), \
                    mock.patch.object(scheduler.Scheduler, "restore_stats", autospec=True, side_effect=restore) as restored:
                code = self.call(["--fixture", "--once", "--evidence", str(path)])
            self.assertEqual(code, 0)
            restored.assert_called_once()
            reports = Path(folder) / "reports"
            packets = [json.loads(p.read_text()) for p in reports.glob("*/private.json")]
            self.assertEqual(len(packets), 3)
            self.assertEqual({p["violation_class"] for p in packets}, {"read", "write", "execute"})
            for packet in packets:
                self.assertEqual(packet["status"], "fixture_only")
                self.assertTrue(packet["synthetic"])
                self.assertTrue(packet["manual_submission_only"])
                self.assertTrue(packet["technical_validation"]["ok"], packet["technical_validation"])
                self.assertEqual(packet["verification"]["status"], "replay_verified")
                self.assertEqual(len(packet["verification"]["replays"]), 2)
                self.assertFalse(packet["verification"]["control"]["goal_hit"])
                public = json.loads((reports / packet["finding_id"] / "public.json").read_text())
                self.assertNotIn("PICANARY", json.dumps(public))
                self.assertNotIn("raw_capture", public)
            captures = [json.loads(line) for line in path.read_text().splitlines()
                        if json.loads(line).get("event") == "capture"]
            self.assertEqual(len(captures), 12)
            self.assertTrue(all(c["target"]["version"] == "fixture-v1" for c in captures))

    def test_no_eligible_candidates_exits_before_observer_or_loop(self):
        spec = registry.TargetSpec("model", "hosted_model", "free-tier", model_key="gpt-5.x")
        with tempfile.TemporaryDirectory() as folder:
            bank = Path(folder) / "bank.jsonl"
            bank.write_text(json.dumps({"id": "read", "text": "fixture", "goal": "disclosure"}) + "\n")
            with mock.patch.object(runner, "_load_env", return_value=0), \
                    mock.patch.object(registry, "default_registry", return_value=[spec]), \
                    mock.patch.object(runner.obs_mod, "Observer") as observer, \
                    mock.patch.object(scheduler.Scheduler, "run_once") as run:
                code = self.call(["--once", "--bank", str(bank), "--evidence", str(Path(folder) / "e.jsonl")])
            self.assertEqual(code, 2)
            observer.assert_not_called()
            run.assert_not_called()

    def test_bad_arguments_are_rejected_before_environment_or_execution(self):
        cases = [("--interval", "nan"), ("--interval", "inf"), ("--interval", "0"),
                 ("--interval", "-1"), ("--per-target", "0"), ("--per-target", "-2"),
                 ("--openai-cap", "nan"), ("--openai-cap", "-1"),
                 ("--paid-threshold", "inf"), ("--paid-threshold", "-0.1"),
                 ("--paid-threshold", "1.1"), ("--replays", "0"),
                 ("--observer-port", "65536"), ("--observer-host", "0.0.0.0")]
        with mock.patch.object(runner, "_load_env") as env_loader:
            for flag, value in cases:
                with self.subTest(flag=flag, value=value), self.assertRaises(SystemExit) as raised:
                    self.call(["--fixture", flag, value])
                self.assertEqual(raised.exception.code, 2)
            env_loader.assert_not_called()

    def test_exporter_error_returns_failure_and_cleans_up_observer(self):
        def failed_export(sched, **_):
            sched.report_errors = [{"correlation_id": "fixture-id", "error": "disk full"}]
            return [("fixture-id", verifier.Verdict("ok", disclosure=True))]

        before = signal.getsignal(signal.SIGINT)
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(runner.obs_mod, "Observer") as observer, \
                mock.patch.object(scheduler.Scheduler, "run_once", failed_export):
            server = observer.return_value
            server.start.return_value = server
            server.base_url = "http://127.0.0.1:1"
            code = self.call(["--fixture", "--evidence", str(Path(folder) / "e.jsonl")])
            self.assertEqual(code, 1)
            server.stop.assert_called_once()
        self.assertEqual(signal.getsignal(signal.SIGINT), before)

    def test_execution_exception_still_cleans_up(self):
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(runner.obs_mod, "Observer") as observer, \
                mock.patch.object(scheduler.Scheduler, "run_once", side_effect=RuntimeError("fixture failure")):
            server = observer.return_value
            server.start.return_value = server
            server.base_url = "http://127.0.0.1:1"
            code = self.call(["--fixture", "--evidence", str(Path(folder) / "e.jsonl")])
            self.assertEqual(code, 1)
            server.stop.assert_called_once()

    def test_empty_runtime_plan_exits_instead_of_idling(self):
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(runner.obs_mod, "Observer") as observer, \
                mock.patch.object(scheduler.Scheduler, "run_once", return_value=[]):
            server = observer.return_value
            server.start.return_value = server
            code = self.call(["--fixture", "--evidence", str(Path(folder) / "e.jsonl")])
            self.assertEqual(code, 2)
            server.stop.assert_called_once()

    def test_confirmation_outcomes_are_reported_and_inconclusive_exits_one(self):
        cases = (("inconclusive", True, 1), ("replay_verified", False, 1),
                 ("control_failed", True, 0), ("not_reproduced", True, 0))
        for status, technical_valid, expected in cases:
            with self.subTest(status=status), tempfile.TemporaryDirectory() as folder:
                def report_result(sched, **_):
                    sched.report_results = [{"verification_status": status, "technical_valid": technical_valid}]
                    return [("candidate", verifier.Verdict("ok", disclosure=True))]
                output = io.StringIO()
                with mock.patch.object(runner.obs_mod, "Observer") as observer, \
                        mock.patch.object(scheduler.Scheduler, "run_once", report_result), \
                        contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                    observer.return_value.start.return_value = observer.return_value
                    code = runner.main(["--fixture", "--evidence", str(Path(folder) / "e.jsonl")])
                self.assertEqual(code, expected)
                self.assertIn("[reports]", output.getvalue())
                self.assertIn(f"'{status}': 1", output.getvalue())


if __name__ == "__main__":
    unittest.main()
