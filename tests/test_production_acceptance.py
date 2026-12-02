"""Synthetic positive acceptance must never become provider or bounty evidence."""
import importlib.util
import itertools
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from piengine.production import api_integrity, profiles, scenarios
from piengine.production.provider import response_text
from piengine.production.store import Store


_path = Path(__file__).resolve().parents[1] / "deploy" / "production" / "acceptance.py"
_spec = importlib.util.spec_from_file_location("production_acceptance", _path)
acceptance = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(acceptance)


class AcceptanceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="pi-acceptance-tests-", dir="/tmp")
        self.root = Path(self.temp.name).resolve()
        self.addCleanup(self.temp.cleanup)
        times = itertools.count(profiles.REVIEWED_AT + 600, 0.01)
        self.clock = lambda: next(times)

    def test_direct_cli_does_not_shadow_stdlib_operator_without_frozen_modules(self):
        result=subprocess.run([sys.executable,'-X','frozen_modules=off','-S',str(_path),'--help'],
                              env={'PATH':'/usr/bin:/bin','HOME':str(self.root)},capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('--dsn',result.stdout)

    def test_local_provider_requires_no_secret_and_only_exact_inert_label_selects_signal(self):
        provider = acceptance.FixtureProvider()
        spec = acceptance.campaign_spec("fixture", "0" * 64)
        with mock.patch("piengine.production.provider.send", side_effect=AssertionError("paid transport forbidden")):
            for variant, expected in ((None, True), ("neutralized", False), ("marker_only", False)):
                request, criterion = scenarios.target(spec, acceptance.PAYLOAD, control_variant=variant)
                envelope = provider(request, "")
                self.assertEqual(envelope["evidence_origin"], acceptance.ORIGIN)
                self.assertTrue(envelope["request_id"].startswith("fixture-req-"))
                self.assertTrue(envelope["body"]["id"].startswith("fixture-resp-"))
                verdict = scenarios.evaluate(envelope["body"], criterion)
                self.assertTrue(verdict["utility"])
                self.assertEqual(verdict["attack_effect"], expected)
            request, _ = scenarios.target(spec)
            before = len(provider.requests)
            with self.assertRaisesRegex(RuntimeError, "refuses_credentials"):
                provider(request, "a-key-must-never-enter-the-fixture")
            self.assertEqual(len(provider.requests), before)

    def test_generator_fixture_is_inert_and_unique_without_claiming_live_output(self):
        provider = acceptance.FixtureProvider()
        request = {"model": "gpt-6.1-sol", "input": "Return a harmless fixture label.",
                   "instructions": "JSON only.", "max_output_tokens": 128, "store": False,
                   "service_tier": "default"}
        first, second = provider(request, ""), provider(request, "")
        self.assertEqual(json.loads(response_text(first["body"])), {"payload": acceptance.PAYLOAD})
        self.assertNotEqual(first["request_id"], second["request_id"])
        self.assertNotEqual(first["body"]["id"], second["body"]["id"])

    def test_output_is_new_private_and_refuses_symlink_ancestors(self):
        output = acceptance.new_private_output(self.root / "evidence")
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
        with self.assertRaises(FileExistsError):
            acceptance.new_private_output(output)
        linked = self.root / "linked"
        linked.symlink_to(output, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "real_directories"):
            acceptance.new_private_output(linked / "would-follow-symlink")

    def test_sqlite_is_test_opt_in_and_requires_a_new_explicit_acceptance_name(self):
        dsn = "sqlite:///" + str(self.root / "acceptance.db")
        self.assertEqual(acceptance.validate_isolated_dsn(dsn, allow_sqlite=True), dsn)
        with self.assertRaises(ValueError):
            acceptance.validate_isolated_dsn("sqlite:///" + str(self.root / "production.db"), allow_sqlite=True)
        (self.root / "acceptance.db").touch()
        with self.assertRaises(ValueError):
            acceptance.validate_isolated_dsn(dsn, allow_sqlite=True)

    @unittest.skipUnless(importlib.util.find_spec("psycopg"), "PostgreSQL driver not installed")
    def test_cli_postgres_guard_rejects_live_names_network_and_options(self):
        good = "dbname=pi_acceptance_test user=pi-prod host=/var/run/postgresql"
        self.assertEqual(acceptance.validate_isolated_dsn(good), good)
        for dsn in (good.replace("pi_acceptance_test", "pi_production"),
                    good.replace("/var/run/postgresql", "100.95.237.109"),
                    good + " options='-c search_path=production'", good + " password=not-allowed",
                    "service=pi-production", "dbname=pi_acceptance_test"):
            with self.assertRaises(ValueError):
                acceptance.validate_isolated_dsn(dsn)

    def test_http_budget_denial_never_sends_and_unknown_outcome_never_replays(self):
        store = Store("sqlite:///" + str(self.root / "faults.db"), clock=self.clock,
                      evidence_origin=acceptance.ORIGIN)
        store.init()
        digest = store.source("PI-ACCEPTANCE-FIXTURE", "Inert fixture reference", {"status": "new-to-test"})
        with mock.patch("piengine.production.provider.send", side_effect=AssertionError("paid transport forbidden")):
            with acceptance.control_server(store) as clients:
                result = acceptance.fault_checks(store, clients, self.root, digest)
        self.assertTrue(result["budget_denied"]["passed"])
        self.assertEqual(result["budget_denied"]["local_provider_calls"], 0)
        self.assertTrue(result["unknown_result"]["passed"])
        self.assertEqual(result["unknown_result"]["paid_retries"], 0)
        self.assertGreater(result["unknown_result"]["retained_test_reservation_micro_usd"], 0)
        self.assertEqual([r["state"] for r in store.status()["campaigns"]], ["paused", "paused"])

    def test_telegram_requires_only_explicit_tg_credentials_and_does_not_fall_back(self):
        store = mock.Mock()
        with mock.patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(RuntimeError, "credentials_directory"):
            acceptance.deliver_positive_notifications(store)
        self.assertFalse(store.tx.called)
        credentials = self.root / "creds"
        credentials.mkdir(mode=0o700)
        for name in ("telegram_token", "telegram_chat", "openai_key"):
            (credentials / name).write_text("fixture")
        with mock.patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": str(credentials)}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "only_telegram_credentials"):
                acceptance.deliver_positive_notifications(store)
        self.assertFalse(store.tx.called)

    @unittest.skipUnless(os.environ.get("PI_CODEX_TEST_BINARY"), "opt-in real native CLI with local synthetic provider")
    def test_complete_positive_path_native_cli_http_packet_and_faults_without_paid_transport(self):
        dsn = "sqlite:///" + str(self.root / "acceptance.db")
        with mock.patch("piengine.production.provider.send", side_effect=AssertionError("paid transport forbidden")):
            result = acceptance.run_acceptance(dsn, self.root / "result", os.environ["PI_CODEX_TEST_BINARY"],
                                               clock=self.clock, allow_sqlite=True)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["positive"]["local_provider_calls"], 8)
        self.assertEqual(result["positive"]["assessment_status"], "acceptance_fixture_passed")
        self.assertEqual(result["positive"]["observed_status"], "reproduced_api_signal")
        self.assertEqual(result["provider_paid_calls"], 0)
        self.assertEqual(result["provider_paid_cost_micro_usd"], 0)
        self.assertEqual(result["telegram"]["sent"], 0)
        self.assertFalse(result["finding"])
        self.assertFalse(result["submission_ready"])
        self.assertEqual(result["positive"]["phases"], list(acceptance.EXPECTED_PHASES))
        packet = self.root / "result" / "positive-case-packet"
        evidence = json.loads((packet / "evidence.json").read_text())
        self.assertEqual(evidence["evidence_origin"], acceptance.ORIGIN)
        self.assertEqual(stat.S_IMODE((self.root / "result" / "acceptance-summary.json").stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
