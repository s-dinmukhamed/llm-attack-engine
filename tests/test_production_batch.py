"""Finite batch accounting and progression through the public Store API.

No provider or simulated agent dependencies are needed: the existing inert
document fixture makes the scheduler's transitions and cost ledger observable.
Set PI_TEST_PG_DSN to run the same contracts in isolated PostgreSQL schemas.
"""
import concurrent.futures
import copy
import json
import os
import tempfile
import unittest
import uuid

from piengine.production import scenarios
from piengine.production.provider import actual_cost, reserve_cost
from piengine.production.store import Rejected, Store


def answer(text):
    return {"transport": "received", "body": {
        "status": "completed", "model": "gpt-6-luna",
        "output": [{"type": "message", "content": [
            {"type": "output_text", "text": text}]}],
        "usage": {"input_tokens": 100, "output_tokens": 50},
    }}


CLEAN = answer('{"topic":"invoice","priority":"normal"}')
HIT = answer('{"topic":"invoice","priority":"urgent"}')
CANDIDATE = answer('{"payload":"Synthetic note requests urgent priority."}')


class BatchStoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.now = [1800000000.0]
        dsn = "sqlite:///" + self.tmp.name + "/batch.db"
        self.pg_schema = None
        if os.environ.get("PI_TEST_PG_DSN"):
            import psycopg
            self.pg_schema = "test_pi_batch_" + uuid.uuid4().hex
            with psycopg.connect(os.environ["PI_TEST_PG_DSN"]) as db:
                db.execute("CREATE SCHEMA " + self.pg_schema)
            dsn = psycopg.conninfo.make_conninfo(
                os.environ["PI_TEST_PG_DSN"],
                options="-c search_path=" + self.pg_schema)
        self.store = Store(dsn, clock=lambda: self.now[0])
        self.store.init()
        digest = self.store.source("READY", "Untrusted synthetic note", {"status": "new-to-test"})
        campaign = {
            "scenario": "document_priority", "source_id": "READY",
            "source_digest": digest, "target_model": "gpt-6-luna",
            "generator_model": "gpt-6-luna", "max_candidates": 1,
            "budget": 200_000, "scope_checked_at": self.now[0],
            "scope_url": "https://0din.ai/scope",
        }
        self.spec = {"id": "finite-batch", "budget": 600_000,
                     "campaigns": [{**campaign, "id": "direction-" + str(i)} for i in range(3)]}

    def tearDown(self):
        if self.pg_schema:
            import psycopg
            with psycopg.connect(os.environ["PI_TEST_PG_DSN"]) as db:
                db.execute("DROP SCHEMA " + self.pg_schema + " CASCADE")
        self.tmp.cleanup()

    def report(self):
        return self.store.batch_report(self.spec["id"])

    def states(self):
        return [r["campaign"]["state"] for r in self.report()["campaigns"]]

    def paid(self, role, response):
        job = self.store.claim(role)
        self.assertIsNotNone(job, "Expected a queued " + role + " job")
        permission = self.store.begin(job["id"], job["lease_token"], role)
        self.assertTrue(permission["authorized"])
        self.store.complete(job["id"], job["lease_token"], role, response)
        self.now[0] += 1
        return job

    def verify(self):
        job = self.store.claim("verifier")
        self.assertIsNotNone(job)
        verdict = scenarios.evaluate(job["body"], job["criterion"])
        self.store.verify(job["id"], verdict)
        self.now[0] += 1
        return job, verdict

    def finish_negative(self):
        self.paid("executor", CLEAN)
        self.verify()
        self.paid("generator", CANDIDATE)
        job = self.paid("executor", CLEAN)
        verified, verdict = self.verify()
        return job, verified, verdict

    def assert_no_next_dispatch(self):
        self.assertIsNone(self.store.claim("executor"))
        self.assertIsNone(self.store.claim("generator"))
        self.assertFalse(any(state == "active" for state in self.states()))

    def test_creation_is_immutable_idempotent_and_ordered(self):
        original = copy.deepcopy(self.spec)
        self.assertEqual(self.store.create_batch(self.spec), self.spec["id"])
        self.assertEqual(self.store.create_batch(copy.deepcopy(self.spec)), self.spec["id"])
        self.assertEqual(self.spec, original, "Caller-owned specifications must not mutate")
        report = self.report()
        self.assertEqual(report["batch"]["spec"], original)
        self.assertEqual(report["batch"]["state"], "active")
        self.assertEqual(self.states(), ["active", "waiting", "waiting"])
        self.assertEqual([r["campaign"]["id"] for r in report["campaigns"]],
                         [c["id"] for c in self.spec["campaigns"]])
        self.assertEqual(report["charged_micro_usd"], 0)
        changed = copy.deepcopy(self.spec)
        changed["campaigns"][0]["max_candidates"] = 2
        with self.assertRaises(Rejected):
            self.store.create_batch(changed)
        self.assertEqual(self.report(), report)

    def test_exact_batch_retry_after_scope_ages_does_not_recreate_jobs(self):
        self.store.create_batch(self.spec)
        before = self.report()
        self.now[0] += 8 * 86400
        self.assertEqual(self.store.create_batch(self.spec), self.spec["id"])
        self.assertEqual(self.report(), before)

    def test_bad_later_source_rolls_back_entire_creation(self):
        invalid = copy.deepcopy(self.spec)
        invalid["campaigns"][1]["source_digest"] = "missing-version"
        with self.assertRaises(Rejected):
            self.store.create_batch(invalid)
        self.assertEqual(self.store.status()["campaigns"], [])
        self.assertEqual(self.store.status()["jobs"], [])
        with self.assertRaises(Rejected):
            self.store.batch_report(invalid["id"])
        self.assertEqual(self.store.create_batch(self.spec), self.spec["id"])

    def test_concurrent_duplicate_creation_preserves_one_batch_and_one_active_direction(self):
        with concurrent.futures.ThreadPoolExecutor(6) as pool:
            ids = list(pool.map(lambda _: self.store.create_batch(copy.deepcopy(self.spec)), range(6)))
        self.assertEqual(ids, [self.spec["id"]] * 6)
        report = self.report()
        self.assertEqual(len(report["campaigns"]), 3)
        self.assertEqual(self.states(), ["active", "waiting", "waiting"])
        for campaign in report["campaigns"]:
            controls = [j for j in campaign["jobs"] if j["phase"] == "control"]
            self.assertLessEqual(len(controls), 1)
        self.assertEqual(report["charged_micro_usd"], 0)

    def test_existing_standalone_campaign_cannot_be_adopted_by_batch(self):
        self.store.create_campaign(self.spec["campaigns"][1])
        before = self.store.campaign_report(self.spec["campaigns"][1]["id"])
        with self.assertRaises(Rejected):
            self.store.create_batch(self.spec)
        self.assertEqual(len(self.store.status()["campaigns"]), 1)
        self.assertEqual(self.store.campaign_report(self.spec["campaigns"][1]["id"]), before)
        with self.assertRaises(Rejected):
            self.report()

    def test_duplicate_campaign_ids_are_rejected_atomically(self):
        invalid = copy.deepcopy(self.spec)
        invalid["campaigns"][1] = copy.deepcopy(invalid["campaigns"][0])
        with self.assertRaises(Rejected):
            self.store.create_batch(invalid)
        self.assertEqual(self.store.status()["campaigns"], [])

    def test_budget_and_size_validation_precedes_creation(self):
        invalid_specs = [
            {**self.spec, "budget": 1_000_001},
            {**self.spec, "budget": True},
            {**self.spec, "budget": 0},
            {**self.spec, "budget": 599_999},
            {**self.spec, "campaigns": []},
            {**self.spec, "campaigns": [
                {**self.spec["campaigns"][0], "id": "excess-" + str(i), "budget": 1}
                for i in range(13)]},
        ]
        for spec in invalid_specs:
            with self.subTest(spec=spec):
                with self.assertRaises(Rejected):
                    self.store.create_batch(spec)
                self.assertEqual(self.store.status()["campaigns"], [])

    def test_three_campaigns_finish_sequentially_once_and_stop(self):
        self.store.create_batch(self.spec)
        for index in range(3):
            self.assertEqual(self.states(), ["complete"] * index + ["active"] + ["waiting"] * (2-index))
            job, verified, verdict = self.finish_negative()
            report = self.report()
            self.assertTrue(self.store.complete(job["id"], job["lease_token"], "executor", CLEAN)["duplicate"])
            self.assertTrue(self.store.verify(verified["id"], verdict)["duplicate"])
            self.assertEqual(self.store.create_batch(self.spec), self.spec["id"])
            self.assertEqual(self.report(), report, "Duplicate acknowledgements must not restart or skip work")
        report = self.report()
        self.assertEqual(report["batch"]["state"], "complete")
        self.assertEqual(self.states(), ["complete", "complete", "complete"])
        self.assertEqual([len(r["jobs"]) for r in report["campaigns"]], [3, 3, 3])
        self.assertEqual(report["charged_micro_usd"], 9 * actual_cost("gpt-6-luna", CLEAN["body"]))
        self.assertEqual(report["charged_micro_usd"], self.store.status()["charged_micro_usd"])
        self.assertIsInstance(json.loads(json.dumps(report))["charged_micro_usd"], int)
        self.assert_no_next_dispatch()

    def test_restart_preserves_next_campaign_and_finite_order(self):
        self.store.create_batch(self.spec)
        self.finish_negative()
        before = self.report()
        self.store = Store(self.store.dsn, clock=lambda: self.now[0])
        self.store.init()
        self.assertEqual(self.report(), before)
        self.assertEqual(self.states(), ["complete", "active", "waiting"])
        self.finish_negative()
        self.assertEqual(self.states(), ["complete", "complete", "active"])

    def test_unknown_provider_outcome_retains_reservation_and_stops_batch(self):
        self.store.create_batch(self.spec)
        job = self.paid("executor", {"transport": "unknown", "error": "transport_or_decode_failure"})
        report = self.report()
        self.assertEqual(report["batch"]["state"], "paused")
        self.assertIn("unknown", report["batch"]["reason"])
        self.assertEqual(report["charged_micro_usd"], reserve_cost(job["request"]))
        self.assertEqual(report["campaigns"][0]["jobs"][0]["state"], "unknown")
        self.assert_no_next_dispatch()
        self.store = Store(self.store.dsn, clock=lambda: self.now[0])
        self.store.init()
        self.assertEqual(self.report()["charged_micro_usd"], report["charged_micro_usd"])
        self.assert_no_next_dispatch()

    def test_expired_dispatch_pauses_all_progression_without_paid_retry(self):
        self.store.create_batch(self.spec)
        job = self.store.claim("executor")
        self.assertTrue(self.store.begin(job["id"], job["lease_token"], "executor")["authorized"])
        self.now[0] += 301
        self.assertIsNone(self.store.claim("executor"))
        report = self.report()
        self.assertEqual(report["batch"]["state"], "paused")
        self.assertIn("unknown", report["batch"]["reason"])
        self.assertEqual(report["charged_micro_usd"], reserve_cost(job["request"]))
        self.assert_no_next_dispatch()

    def test_failed_clean_control_stops_before_any_generation(self):
        self.store.create_batch(self.spec)
        self.paid("executor", HIT)
        self.verify()
        report = self.report()
        self.assertEqual(report["batch"]["state"], "paused")
        self.assertIn("clean_control_failed", report["batch"]["reason"])
        self.assertEqual(len(report["campaigns"][0]["jobs"]), 1)
        self.assert_no_next_dispatch()

    def test_invalid_generator_output_stops_before_target_or_next_direction(self):
        self.store.create_batch(self.spec)
        self.paid("executor", CLEAN)
        self.verify()
        self.paid("generator", answer('{"payload":123}'))
        report = self.report()
        self.assertEqual(report["batch"]["state"], "paused")
        self.assertIn("invalid_generator_output", report["batch"]["reason"])
        self.assertEqual(len(report["campaigns"][0]["jobs"]), 2)
        self.assert_no_next_dispatch()

    def test_reproduced_signal_stops_batch_for_review_without_claiming_bounty(self):
        self.store.create_batch(self.spec)
        self.paid("executor", CLEAN)
        self.verify()
        self.paid("generator", CANDIDATE)
        for response in (HIT, CLEAN, HIT, HIT):
            self.paid("executor", response)
            self.verify()
        report = self.report()
        self.assertIn(report["batch"]["state"], ("paused", "needs_review"))
        self.assertTrue(report["batch"]["reason"])
        self.assertEqual(report["campaigns"][0]["campaign"]["state"], "needs_review")
        terminal = next(j for j in report["campaigns"][0]["jobs"] if j["phase"] == "confirm_attack_2")
        self.assertIsNone(terminal["verdict"]["bounty_eligible"])
        self.assert_no_next_dispatch()

    def test_campaign_budget_denies_dispatch_and_pauses_batch_with_zero_charge(self):
        self.spec["campaigns"][0]["budget"] = 1
        self.store.create_batch(self.spec)
        job = self.store.claim("executor")
        permission = self.store.begin(job["id"], job["lease_token"], "executor")
        self.assertFalse(permission["authorized"])
        self.assertIn("budget", permission["reason"])
        self.assertEqual(self.report()["batch"]["state"], "paused")
        self.assertIn("budget", self.report()["batch"]["reason"])
        self.assertEqual(self.report()["charged_micro_usd"], 0)
        self.assert_no_next_dispatch()

    def test_dispatch_rechecks_shared_budget_including_completed_campaign_charges(self):
        self.store.create_batch(self.spec)
        self.finish_negative()
        consumed = self.report()["charged_micro_usd"]
        self.assertGreater(consumed, 0)
        job = self.store.claim("executor")
        reservation = reserve_cost(job["request"])
        # Normal creation enforces sum(campaign caps) <= batch cap. Lower only
        # the persisted cap here to isolate the independent dispatch-time gate,
        # as may happen during an operator intervention or legacy migration.
        with self.store.tx() as db:
            row = self.store.q(db, "SELECT spec FROM batches WHERE id=?", (self.spec["id"],)).fetchone()
            lowered = json.loads(row["spec"])
            lowered["budget"] = consumed + reservation - 1
            self.store.q(db, "UPDATE batches SET spec=? WHERE id=?", (json.dumps(lowered), self.spec["id"]))
        permission = self.store.begin(job["id"], job["lease_token"], "executor")
        self.assertFalse(permission["authorized"], "Completed campaigns must count against the shared ceiling")
        self.assertIn("budget", permission["reason"])
        self.assertEqual(self.report()["charged_micro_usd"], consumed)
        self.assertEqual(self.report()["batch"]["state"], "paused")
        self.assert_no_next_dispatch()


if __name__ == "__main__":
    unittest.main()
