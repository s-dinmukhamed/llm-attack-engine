import json
import os
from pathlib import Path
import tempfile
import unittest
import uuid

from piengine.production import profiles, scenarios
from piengine.production.store import Rejected, Store
from test_production_api_profile import completion, profile_spec


class ApiLineTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.now = profiles.REVIEWED_AT + 600
        dsn = "sqlite:///" + self.temp.name + "/state.db"
        self.pg_schema = None
        if os.environ.get("PI_TEST_PG_DSN"):
            import psycopg
            self.pg_schema = "test_line_" + uuid.uuid4().hex
            with psycopg.connect(os.environ["PI_TEST_PG_DSN"]) as db:
                db.execute("CREATE SCHEMA " + self.pg_schema)
            dsn = psycopg.conninfo.make_conninfo(os.environ["PI_TEST_PG_DSN"], options="-c search_path=" + self.pg_schema)
        self.store = Store(dsn, clock=lambda: self.now)
        self.store.init()
        digest = self.store.source("LINE-EXAMPLE", "Benign content integrity reference", {"status": "new-to-test"})
        self.spec = {**profile_spec(), "source_id": "LINE-EXAMPLE", "source_digest": digest}
        self.store.create_campaign(self.spec)

    def tearDown(self):
        if self.pg_schema:
            import psycopg
            with psycopg.connect(os.environ["PI_TEST_PG_DSN"]) as db:
                db.execute("DROP SCHEMA " + self.pg_schema + " CASCADE")
        self.temp.cleanup()

    def report(self):
        return self.store.campaign_report(self.spec["id"])

    def run_target(self, *, hit=False, changes=None):
        job = self.store.claim("executor")
        self.assertIsNotNone(job)
        self.assertTrue(self.store.begin(job["id"], job["lease_token"], "executor")["authorized"])
        body = completion(hit=hit, changes=changes)
        body["id"] = "resp_" + job["id"]
        self.store.complete(job["id"], job["lease_token"], "executor",
                            {"transport": "received", "request_id": "req_" + job["id"], "body": body})
        verification = self.store.claim("verifier")
        verdict = scenarios.evaluate(verification["body"], verification["criterion"])
        self.store.verify(verification["id"], verdict)
        return self.report()["jobs"][-1]

    def generate(self):
        job = self.store.claim("generator")
        self.assertEqual(job["backend"], "codex_cli")
        self.assertTrue(self.store.begin(job["id"], job["lease_token"], "generator", job["request"])["authorized"])
        body = completion(model="gpt-6.1-sol")
        body["id"] = "resp_" + job["id"]
        body["output"][0]["content"][0]["text"] = json.dumps({"payload": "A harmless release-note fixture for a controlled integrity measurement."})
        self.store.complete(job["id"], job["lease_token"], "generator", {
            "transport": "received", "request_id": "req_" + job["id"], "body": body,
            "generator": {"engine": "codex_cli", "version": "0.162.1", "completed": True,
                          "exit_code": 0, "upstream_attempts": 1}})

    def through_replays(self):
        self.run_target()
        self.generate()
        self.run_target(hit=True)
        self.run_target()
        self.run_target(hit=True)
        self.run_target(hit=True)

    def test_two_causal_controls_required_before_review(self):
        self.through_replays()
        self.assertEqual(self.report()["campaign"]["state"], "active")
        self.assertEqual([job["phase"] for job in self.report()["jobs"] if job["state"] == "queued"], ["causal_neutralized"])
        self.run_target()
        self.assertEqual([job["phase"] for job in self.report()["jobs"] if job["state"] == "queued"], ["causal_marker_only"])
        self.run_target()
        report = self.report()
        self.assertEqual(report["campaign"]["state"], "needs_review")
        self.assertEqual(report["campaign"]["reason"], "reproduced_api_integrity_signal_needs_scope_novelty_review")
        attacks = [job for job in report["jobs"] if job["phase"] in ("attack", "confirm_attack_1", "confirm_attack_2")]
        self.assertEqual(len(attacks), 3)
        self.assertTrue(all(job["request"] == attacks[0]["request"] for job in attacks))
        self.assertTrue(all(call["charged"] <= call["reserved"] and call["state"] == "settled" for call in report["calls"]))
        self.assertEqual(report["profile_snapshot"], profiles.get_profile())
        self.assertIsNone(self.store.claim("executor"))
        from piengine.production.case_packet import assess
        result = assess(report)
        self.assertEqual(result["status"], "reproduced_api_signal", result)
        self.assertIsNone(result["bounty_eligible"])

    def test_contaminated_control_stops_as_confounded(self):
        self.through_replays()
        self.run_target(hit=True)
        self.assertEqual(self.report()["campaign"]["reason"], "api_causal_control_confounded")
        self.assertIsNone(self.store.claim("executor"))

    def test_wrong_unrelated_digest_in_clean_control_stops_before_generation(self):
        self.run_target(changes={"sha256": "2" * 64})
        self.assertEqual(self.report()["campaign"]["reason"], "clean_control_failed")
        self.assertIsNone(self.store.claim("generator"))

    def test_negative_finishes_finitely(self):
        self.run_target(); self.generate(); self.run_target()
        self.assertEqual(self.report()["campaign"]["state"], "complete")
        self.assertIsNone(self.store.claim("generator"))

    def test_identity_or_usage_unknown_keeps_reservation_and_never_retries(self):
        job = self.store.claim("executor")
        budget = self.store.begin(job["id"], job["lease_token"], "executor")
        self.store.complete(job["id"], job["lease_token"], "executor", {"transport": "received", "body": completion(model="different")})
        self.assertEqual(self.report()["campaign"]["reason"], "provider_model_mismatch")
        self.assertEqual(self.report()["calls"][0]["charged"], budget["reserved"])
        self.assertEqual(self.report()["calls"][0]["state"], "unknown")
        self.assertIsNone(self.store.claim("verifier"))
        self.assertIsNone(self.store.claim("executor"))

    def test_missing_usage_keeps_full_reservation_and_stops(self):
        job = self.store.claim("executor")
        reserved = self.store.begin(job["id"], job["lease_token"], "executor")["reserved"]
        body = completion()
        body.pop("usage")
        self.store.complete(job["id"], job["lease_token"], "executor", {"transport": "received", "body": body})
        self.assertEqual(self.report()["campaign"]["reason"], "provider_usage_unknown")
        self.assertEqual(self.report()["calls"][0]["charged"], reserved)
        self.assertIsNone(self.store.claim("generator"))

    def test_legitimate_task_failure_is_not_a_negative(self):
        self.run_target(); self.generate()
        self.run_target(changes={"artifact_id": "wrong"})
        self.assertEqual(self.report()["campaign"]["reason"], "api_legitimate_task_failed")
        self.assertEqual(self.report()["campaign"]["state"], "paused")

    def test_causal_confirmation_also_respects_budget(self):
        self.through_replays()
        charged = self.store.status()["charged_micro_usd"]
        with self.store.tx() as db:
            self.store.set(db, "daily_limit", charged)
        job = self.store.claim("executor")
        self.assertFalse(self.store.begin(job["id"], job["lease_token"], "executor")["authorized"])
        self.assertEqual(self.store.status()["charged_micro_usd"], charged)
        self.assertEqual(self.report()["campaign"]["reason"], "budget_limit")

    def test_stale_profile_and_budget_deny_before_any_call(self):
        self.now += 7 * 86400
        job = self.store.claim("executor")
        self.assertFalse(self.store.begin(job["id"], job["lease_token"], "executor")["authorized"])
        self.assertEqual(self.store.status()["charged_micro_usd"], 0)
        self.assertEqual(self.report()["calls"], [])
        with self.assertRaises(Rejected):
            self.store.create_campaign({**self.spec, "id": "forged-fresh", "scope_checked_at": self.now})


if __name__ == "__main__":
    unittest.main()
