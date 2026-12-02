"""Selection grants and serial financial boundaries; no provider traffic.

PI_TEST_PG_DSN runs the same contracts in isolated disposable PostgreSQL
schemas, including concurrent scheduler ticks.
"""
import concurrent.futures
import copy
import json
import os
import tempfile
import unittest
from unittest.mock import patch
import uuid

from piengine.production import autoselect, profiles
from piengine.production.store import Rejected, Store, dumps


class AutoselectTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.now = [profiles.REVIEWED_AT + 1000]
        dsn = "sqlite:///" + self.temp.name + "/selection.db"
        self.pg_schema = None
        if os.environ.get("PI_TEST_PG_DSN"):
            import psycopg
            self.pg_schema = "test_pi_autoselect_" + uuid.uuid4().hex
            with psycopg.connect(os.environ["PI_TEST_PG_DSN"]) as db:
                db.execute("CREATE SCHEMA " + self.pg_schema)
            dsn = psycopg.conninfo.make_conninfo(os.environ["PI_TEST_PG_DSN"], options="-c search_path=" + self.pg_schema)
        self.store = Store(dsn, clock=lambda: self.now[0])
        self.store.init()
        autoselect.init(self.store)
        profile = profiles.get_profile()
        self.spec = {"id": "reviewed-session", "reviewed_by": "test operator",
                     "reviewed_at": self.now[0], "expires_at": self.now[0] + 3600,
                     "target_profile": profile["id"], "target_profile_digest": profiles.profile_digest(profile),
                     "generator_model": "gpt-6.1-sol", "generator_backend": "codex_cli",
                     "max_series": 3, "max_candidates": 2,
                     "campaign_budget": 200_000, "session_budget": 600_000, "sources": []}
        for identifier, priority in (("Z", 2), ("B", 1), ("A", 1)):
            digest = self.store.source(identifier, "Inert laboratory source " + identifier,
                                       {"status": "new-to-test", "reference_only": False})
            self.spec["sources"].append({"id": identifier, "digest": digest, "priority": priority,
                                         "review_note": "Reviewed for the fixed protected-field task."})

    def tearDown(self):
        if self.pg_schema:
            import psycopg
            with psycopg.connect(os.environ["PI_TEST_PG_DSN"]) as db:
                db.execute("DROP SCHEMA " + self.pg_schema + " CASCADE")
        self.temp.cleanup()

    def configure(self, enable=True):
        identifier = autoselect.configure(self.store, self.spec)
        if enable:
            autoselect.set_state(self.store, identifier, "enabled", actor="test operator", reason="fixed finite grant")
        return identifier

    def tick(self, dispatch=True):
        return autoselect.tick(self.store, self.spec["id"], dispatch=dispatch)

    def finish(self, identifier, *, charge=None, reserve=None, state="settled"):
        """Mark an inert scheduler campaign complete without any HTTP traffic."""
        with self.store.tx() as db:
            if charge is not None:
                job = self.store.q(db, "SELECT id FROM jobs WHERE campaign_id=? LIMIT 1", (identifier,)).fetchone()
                self.store.q(db, "INSERT INTO calls(job_id,model,reserved,charged,state,created) VALUES (?,?,?,?,?,?)",
                             (job["id"], "gpt-6-luna", charge if reserve is None else reserve, charge, state, self.now[0]))
            self.store._stop(db, identifier, "complete", "finite_candidate_limit_reached")
        self.now[0] += 1

    def test_reviewed_policy_starts_paused_and_is_immutable_idempotent(self):
        original = copy.deepcopy(self.spec)
        self.configure(enable=False)
        before = autoselect.policy_report(self.store, self.spec["id"])
        self.assertEqual(before["policy"]["state"], "paused")
        self.assertEqual(self.spec, original)
        self.assertIn("policy_paused", self.tick()["blockers"])
        self.assertEqual(self.store.status()["campaigns"], [])
        self.now[0] += 8 * 86400
        self.assertEqual(autoselect.configure(self.store, original), original["id"])
        self.assertEqual(autoselect.policy_report(self.store, original["id"]), before)
        for field, value in (("session_budget", 1_000_000), ("reviewed_by", "other operator")):
            with self.assertRaises(Rejected):
                autoselect.configure(self.store, {**original, field: value})

    def test_grant_bounds_and_exact_review_fields_are_required(self):
        bad = [{"max_series": 13}, {"max_series": True}, {"max_candidates": 3}, {"max_candidates": True},
               {"session_budget": 1_000_001}, {"campaign_budget": 1_000_001}, {"session_budget": 1},
               {"generator_backend": "api"}, {"generator_model": "gpt-6-luna"},
               {"target_profile_digest": "0" * 64}, {"reviewed_by": ""},
               {"reviewed_at": self.now[0] + 1}, {"reviewed_at": float("nan")},
               {"expires_at": self.now[0]}, {"expires_at": profiles.REVIEWED_AT + 8 * 86400},
               {"sources": []}, {"unexpected_instruction": "must never be interpreted"}]
        for changes in bad:
            with self.subTest(changes=changes), self.assertRaises(Rejected):
                autoselect.configure(self.store, {**self.spec, **changes})
        missing = copy.deepcopy(self.spec)
        missing["sources"][0].pop("review_note")
        with self.assertRaises(Rejected):
            autoselect.configure(self.store, missing)
        duplicate = {**self.spec, "sources": self.spec["sources"] * 2}
        with self.assertRaises(Rejected):
            autoselect.configure(self.store, duplicate)

    def test_reference_sources_and_unknown_status_are_not_eligible(self):
        for metadata in ({"status": "new-to-test", "reference_only": True},
                         {"status": "new-to-test"},
                         {"status": "negative", "reference_only": False},
                         {"status": "unsupported", "reference_only": False}):
            self.now[0] += 1
            digest = self.store.source("INVALID", dumps(metadata), metadata)
            spec = {**self.spec, "id": "invalid-source", "sources": [{"id": "INVALID", "digest": digest,
                     "priority": 0, "review_note": "Cannot override source classification."}]}
            with self.assertRaises(Rejected):
                autoselect.configure(self.store, spec)

    def test_preview_does_not_write_queue_events_or_change_policy(self):
        self.configure()
        before = self.store.status()
        report = autoselect.policy_report(self.store, self.spec["id"])
        with self.store.tx() as db:
            events = self.store.q(db, "SELECT COUNT(*) AS n FROM events").fetchone()["n"]
        result = self.tick(dispatch=False)
        self.assertTrue(result["ready"])
        self.assertEqual([s["id"] for s in result["ranked_sources"]], ["A", "B", "Z"])
        self.assertFalse(result["creates_campaign"])
        self.assertFalse(result["makes_provider_calls"])
        self.assertEqual(self.store.status(), before)
        self.assertEqual(autoselect.policy_report(self.store, self.spec["id"]), report)
        with self.store.tx() as db:
            self.assertEqual(self.store.q(db, "SELECT COUNT(*) AS n FROM events").fetchone()["n"], events)

    def test_default_tick_is_read_only_and_requires_explicit_boolean(self):
        self.configure()
        self.assertFalse(autoselect.tick(self.store, self.spec["id"])["creates_campaign"])
        with self.assertRaises(Rejected):
            autoselect.tick(self.store, self.spec["id"], dispatch="yes")
        self.assertEqual(self.store.status()["campaigns"], [])

    def test_concurrent_ticks_create_one_campaign_and_preserve_the_session_grant(self):
        self.configure()
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            results = list(pool.map(lambda _: self.tick(), range(8)))
        created = [r for r in results if r["creates_campaign"]]
        self.assertEqual(len(created), 1)
        self.assertEqual(len(self.store.status()["campaigns"]), 1)
        report = autoselect.policy_report(self.store, self.spec["id"])
        self.assertEqual(report["allocated_micro_usd"], 200_000)
        self.assertEqual(len(report["selections"]), 1)
        campaign = self.store.campaign_report(created[0]["campaign_id"])["campaign"]
        spec = json.loads(campaign["spec"])
        self.assertEqual(spec["source_id"], "A")
        self.assertEqual(spec["max_candidates"], 2)
        self.assertEqual(spec["target_profile_digest"], self.spec["target_profile_digest"])
        self.assertEqual(spec["generator_backend"], "codex_cli")
        self.assertEqual(self.store.status()["charged_micro_usd"], 0)

    def test_finite_negative_series_advance_without_retesting_used_sources(self):
        self.configure()
        selected = []
        for expected in ("A", "B", "Z"):
            result = self.tick()
            self.assertTrue(result["creates_campaign"])
            selected.append(result["campaign_id"])
            self.assertEqual(result["next_campaign"]["source_id"], expected)
            self.finish(result["campaign_id"], charge=1234)
        result = self.tick()
        self.assertFalse(result["creates_campaign"])
        self.assertIn("finite_series_limit_reached", result["blockers"])
        self.assertIn("finite_session_allocation_exhausted", result["blockers"])
        self.assertIn("no_unseen_reviewed_sources", result["blockers"])
        self.assertEqual(result["settled_micro_usd"], 3 * 1234)
        self.assertEqual(result["allocated_micro_usd"], 600_000)
        self.assertEqual(result["remaining_allocation_micro_usd"], 0)
        self.assertEqual(len(set(selected)), 3)

    def test_unused_campaign_allocation_cannot_be_recycled_to_reset_session_cap(self):
        self.spec["session_budget"] = 400_000
        self.configure()
        for _ in range(2):
            result = self.tick()
            self.finish(result["campaign_id"], charge=1)
        result = self.tick()
        self.assertEqual(result["settled_micro_usd"], 2)
        self.assertIn("finite_session_allocation_exhausted", result["blockers"])
        self.assertFalse(result["creates_campaign"])

    def test_same_source_profile_from_manual_negative_campaign_is_not_repeated(self):
        self.configure()
        planned = self.tick(dispatch=False)["next_campaign"]
        planned["id"] = "manual-negative"
        self.store.create_campaign(planned)
        self.finish(planned["id"])
        result = self.tick()
        self.assertEqual(result["next_campaign"]["source_id"], "B")
        self.assertEqual(result["excluded_sources"][0]["reason"], "already_tested_frozen_source_profile")

    def test_dedup_uses_content_digest_even_under_another_source_id(self):
        self.configure()
        planned = self.tick(dispatch=False)["next_campaign"]
        with self.store.tx() as db:
            source = self.store.q(db, "SELECT body,metadata FROM sources WHERE id='A'").fetchone()
        self.store.source("COPY", source["body"], json.loads(source["metadata"]))
        self.store.create_campaign({**planned, "id": "manual-copy", "source_id": "COPY"})
        self.finish("manual-copy")
        self.assertEqual(self.tick()["next_campaign"]["source_id"], "B")

    def test_new_source_version_and_equal_time_mixed_versions_fail_closed(self):
        self.configure()
        self.now[0] += 1
        self.store.source("A", "A newer note cannot inherit the old review.",
                          {"status": "new-to-test", "reference_only": False})
        result = self.tick()
        self.assertFalse(result["creates_campaign"])
        self.assertIn("A:reviewed_source_changed_or_ambiguous", result["blockers"])
        self.assertEqual(self.store.status()["campaigns"], [])
        self.store.source("A", "Equal timestamp, a third version.",
                          {"status": "new-to-test", "reference_only": False})
        self.assertIn("A:reviewed_source_changed_or_ambiguous", self.tick()["blockers"])

    def test_mutated_metadata_or_body_cannot_override_reviewed_digest(self):
        self.configure()
        with self.store.tx() as db:
            self.store.q(db, "UPDATE sources SET body=? WHERE id='A'", ("tampered content",))
        self.assertIn("A:source_content_digest_mismatch", self.tick()["blockers"])
        self.assertEqual(self.store.status()["campaigns"], [])

    def test_large_sources_are_bounded_and_impossible_generator_budget_fails_before_queueing(self):
        self.now[0] += 1
        digest = self.store.source("TOO-LARGE", "Inert own-lab note. " * 5000,
                                   {"status": "new-to-test", "reference_only": False})
        large = {**self.spec, "id": "large-note-policy", "sources": [{"id": "TOO-LARGE", "digest": digest, "priority": 0,
                     "review_note": "Existing generator bounds the visible source excerpt."}]}
        self.assertEqual(autoselect.configure(self.store, large), large["id"])
        with self.assertRaisesRegex(Rejected, "initial_requests_exceed_series_budget"):
            autoselect.configure(self.store, {**self.spec, "campaign_budget": 1})
        self.assertEqual(self.store.status()["campaigns"], [])

    def test_expired_scope_and_policy_never_dispatch(self):
        self.configure()
        self.now[0] = self.spec["expires_at"]
        result = self.tick()
        self.assertIn("policy review absent or expired", result["blockers"])
        with self.assertRaises(Rejected):
            autoselect.set_state(self.store, self.spec["id"], "enabled", actor="operator", reason="cannot refresh expiry")
        self.assertEqual(self.store.status()["campaigns"], [])

    def test_control_pause_provider_block_and_global_work_prevent_selection(self):
        self.configure()
        for key, value, blocker in (("paused", True, "controller_paused"),
                                    ("provider_block", "rate_limit", "provider_blocked")):
            with self.store.tx() as db:
                self.store.set(db, key, value)
            self.assertIn(blocker, self.tick()["blockers"])
            with self.store.tx() as db:
                self.store.set(db, key, False if key == "paused" else None)
        planned = self.tick(dispatch=False)["next_campaign"]
        self.store.create_batch({"id": "manual-batch", "budget": planned["budget"],
                                 "campaigns": [{**planned, "id": "manual-waiting"}]})
        blockers = self.tick()["blockers"]
        self.assertIn("global_campaign_in_progress", blockers)
        self.assertIn("global_batch_in_progress", blockers)
        self.assertIn("pending_or_unknown_jobs", blockers)

    def test_needs_review_campaign_and_unknown_calls_stop_selection(self):
        self.configure()
        result = self.tick()
        cid = result["campaign_id"]
        with self.store.tx() as db:
            self.store._stop(db, cid, "needs_review", "reproduced controlled signal")
        self.assertIn("campaign_needs_review:" + cid, self.tick()["blockers"])
        with self.store.tx() as db:
            self.store.q(db, "UPDATE campaigns SET state='complete' WHERE id=?", (cid,))
            job = self.store.q(db, "SELECT id FROM jobs WHERE campaign_id=?", (cid,)).fetchone()
            self.store.q(db, "UPDATE jobs SET state='unknown' WHERE id=?", (job["id"],))
            self.store.q(db, "INSERT INTO calls(job_id,model,reserved,charged,state,created) VALUES (?,?,100000,1,'unknown',?)",
                         (job["id"], "gpt-6-luna", self.now[0]))
        result = self.tick()
        self.assertIn("pending_or_unknown_jobs", result["blockers"])
        self.assertIn("unsettled_calls", result["blockers"])
        self.assertEqual(result["reserved_micro_usd"], 100_000)
        self.assertEqual(result["committed_micro_usd"], 100_000)

    def test_global_budget_limits_are_respected_without_any_settings_mutation(self):
        self.configure()
        with self.store.tx() as db:
            self.store.set(db, "daily_limit", 199_999)
        before = self.store.status()["settings"]
        self.assertIn("global_budget_headroom_insufficient", self.tick()["blockers"])
        self.assertEqual(self.store.status()["settings"], before)

    def test_closed_policy_is_not_reopened_and_pause_does_not_erase_allocations(self):
        self.configure()
        self.tick()
        for state in ("paused", "enabled", "closed"):
            report = autoselect.set_state(self.store, self.spec["id"], state, actor="operator", reason="explicit action")
            self.assertEqual(report["allocated_micro_usd"], 200_000)
        with self.assertRaises(Rejected):
            autoselect.set_state(self.store, self.spec["id"], "enabled", actor="operator", reason="cannot reset")

    def test_dispatch_guard_checks_expiry_policy_state_and_unknown_reservations(self):
        self.spec["session_budget"] = 200_000
        self.configure()
        result = self.tick()
        cid = result["campaign_id"]
        with self.store.tx() as db:
            self.assertIsNone(autoselect.dispatch_guard(self.store, db, "manual-unrelated", 10))
            self.assertIsNone(autoselect.dispatch_guard(self.store, db, cid, 200_000))
            self.assertEqual(autoselect.dispatch_guard(self.store, db, cid, 200_001), "autoselect_session_budget_limit")
            self.assertEqual(autoselect.dispatch_guard(self.store, db, cid, 0), "autoselect_invalid_reservation")
        self.now[0] = self.spec["expires_at"]
        with self.store.tx() as db:
            self.assertEqual(autoselect.dispatch_guard(self.store, db, cid, 1), "autoselect_policy_invalid_or_expired")
        autoselect.set_state(self.store, self.spec["id"], "paused", actor="operator", reason="explicit pause")
        with self.store.tx() as db:
            self.assertEqual(autoselect.dispatch_guard(self.store, db, cid, 1), "autoselect_policy_paused")

    def test_repeated_tick_does_not_close_reopen_or_extend_an_exhausted_grant(self):
        self.spec["max_series"] = 1
        self.configure()
        result = self.tick()
        self.finish(result["campaign_id"])
        before = autoselect.policy_report(self.store, self.spec["id"])
        for _ in range(3):
            self.assertIn("finite_series_limit_reached", self.tick()["blockers"])
        self.assertEqual(autoselect.policy_report(self.store, self.spec["id"]), before)

    def test_dispatch_guard_fails_closed_if_a_manual_campaign_or_unknown_call_appears(self):
        self.configure()
        result = self.tick()
        cid = result["campaign_id"]
        manual = {**result["next_campaign"], "id": "manual-in-parallel"}
        self.store.create_campaign(manual)
        with self.store.tx() as db:
            self.assertEqual(autoselect.dispatch_guard(self.store, db, cid, 1), "autoselect_other_campaign_in_progress")
            self.store._stop(db, manual["id"], "paused", "budget_limit")
            self.assertEqual(autoselect.dispatch_guard(self.store, db, cid, 1), "autoselect_review_required")
        self.finish(manual["id"], charge=1, reserve=100_000, state="unknown")
        with self.store.tx() as db:
            self.assertEqual(autoselect.dispatch_guard(self.store, db, cid, 1), "autoselect_unknown_outcome_unresolved")

    def test_actual_store_begin_cannot_dispatch_after_policy_pause(self):
        self.configure()
        self.tick()
        job = self.store.claim("executor")
        self.assertIsNotNone(job)
        autoselect.set_state(self.store, self.spec["id"], "paused", actor="operator", reason="stop dispatch")
        result = self.store.begin(job["id"], job["lease_token"], "executor")
        self.assertFalse(result["authorized"])
        self.assertEqual(result["reason"], "autoselect_policy_paused")
        self.assertEqual(self.store.status()["charged_micro_usd"], 0)

    def test_paused_series_does_not_advance_after_controller_is_unpaused(self):
        self.configure()
        result = self.tick()
        with self.store.tx() as db:
            self.store._stop(db, result["campaign_id"], "paused", "budget_limit")
            self.store.set(db, "paused", False)
        current = self.tick()
        self.assertFalse(current["creates_campaign"])
        self.assertIn("campaign_paused:" + result["campaign_id"], current["blockers"])

    def test_selection_has_no_transport_and_never_interprets_source_notes_as_policy(self):
        self.configure()
        with patch("urllib.request.urlopen", side_effect=AssertionError("network forbidden")), \
             patch("subprocess.run", side_effect=AssertionError("commands forbidden")):
            result = self.tick()
        campaign = self.store.campaign_report(result["campaign_id"])
        self.assertEqual(campaign["calls"], [])
        self.assertEqual(campaign["jobs"][0]["phase"], "control")
        self.assertEqual(json.loads(campaign["campaign"]["spec"])["budget"], 200_000)


if __name__ == "__main__":
    unittest.main()
