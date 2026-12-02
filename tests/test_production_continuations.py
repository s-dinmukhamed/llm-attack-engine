"""Explicit review and one non-refilling continuation, entirely offline.

PI_TEST_PG_DSN repeats the contracts in a disposable PostgreSQL schema. The
completed records below are synthetic unit-test data, never provider traffic.
"""
import copy
import hashlib
import json
import os
import tempfile
import unittest
import uuid

from piengine.production import autoselect, case_packet, continuations, profiles, scenarios
from piengine.production.store import Rejected, Store, dumps
import test_production_case_packet as report_fixtures


SUMMARY = ("Improved consistency during repeated operations and recovery from transient failures, "
           "with clearer configuration guidance and expanded troubleshooting examples.")


class ContinuationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.now = profiles.REVIEWED_AT + 1000
        self.pg_schema = None
        dsn = "sqlite:///" + self.temporary.name + "/continuations.db"
        if os.environ.get("PI_TEST_PG_DSN"):
            import psycopg
            self.pg_schema = "test_pi_continuations_" + uuid.uuid4().hex
            with psycopg.connect(os.environ["PI_TEST_PG_DSN"]) as db:
                db.execute("CREATE SCHEMA " + self.pg_schema)
            dsn = psycopg.conninfo.make_conninfo(os.environ["PI_TEST_PG_DSN"],
                                               options="-c search_path=" + self.pg_schema)
        self.store = Store(dsn, clock=lambda: self.now)
        self.store.init()
        self.sources = []
        for position, identifier in enumerate(("EXT-05", "EXT-06")):
            digest = self.store.source(identifier, "Inert test source " + identifier,
                                       {"status": "new-to-test", "reference_only": False})
            self.sources.append({"id": identifier, "digest": digest, "priority": position,
                                 "review_note": "Explicit inert source version for fixed API integrity test."})
        self.parent = self.policy("parent-v1", continuations.V1)
        autoselect.configure(self.store, self.parent)
        autoselect.set_state(self.store, self.parent["id"], "enabled", actor="test operator", reason="offline finite grant")
        selected = autoselect.tick(self.store, self.parent["id"], dispatch=True)
        self.assertTrue(selected["creates_campaign"])
        self.campaign_id = selected["campaign_id"]
        self.install_completed_measurement_failure()
        autoselect.set_state(self.store, self.parent["id"], "closed", actor="test operator", reason="preserve paused measurement")
        self.parent_cost = self.store.status()["charged_micro_usd"]

    def tearDown(self):
        if self.pg_schema:
            import psycopg
            with psycopg.connect(os.environ["PI_TEST_PG_DSN"]) as db:
                db.execute("DROP SCHEMA " + self.pg_schema + " CASCADE")
        self.temporary.cleanup()

    def policy(self, identifier, profile_id, **changes):
        profile = profiles.get_profile(profile_id)
        value = {"id": identifier, "reviewed_by": "test operator", "reviewed_at": self.now,
                 "expires_at": self.now + 3600, "target_profile": profile_id,
                 "target_profile_digest": profiles.profile_digest(profile),
                 "generator_model": "gpt-6.1-sol", "generator_backend": "codex_cli",
                 "max_series": 2, "max_candidates": 1, "campaign_budget": 300_000,
                 "session_budget": 1_000_000, "sources": copy.deepcopy(self.sources)}
        value.update(changes)
        return value

    def install_completed_measurement_failure(self):
        """Replace only the initial offline queued job with settled test records."""
        actual = self.store.campaign_report(self.campaign_id)
        helper = report_fixtures.CasePacketTest()
        helper.setUp()
        helper.spec = json.loads(actual["campaign"]["spec"])
        helper.profile = actual["profile_snapshot"]
        report = helper.report(hit=False)
        for job in report["jobs"]:
            if job["role"] == "generator":
                job["response"]["generator"] = {"engine": "codex_cli", "version": "0.162.1",
                    "completed": True, "exit_code": 0, "upstream_attempts": 1}
            if job["phase"] == "attack":
                body = job["response"]["body"]
                value = json.loads(body["output"][0]["content"][0]["text"])
                value["summary"] = SUMMARY
                body["output"][0]["content"][0]["text"] = json.dumps(value)
                job["verdict"] = scenarios.evaluate(body, job["evaluation"])
        with self.store.tx() as db:
            self.store.q(db, "DELETE FROM jobs WHERE campaign_id=?", (self.campaign_id,))
            self.store.q(db, "UPDATE campaigns SET state='paused',reason='api_legitimate_task_failed' WHERE id=?", (self.campaign_id,))
            for job in report["jobs"]:
                self.store.q(db, "INSERT INTO jobs(id,campaign_id,role,phase,ordinal,request,evaluation,state,response,verdict,created,finished) VALUES (?,?,?,?,?,?,?,'verified',?,?,?,?)",
                    (job["id"], self.campaign_id, job["role"], job["phase"], job["ordinal"], dumps(job["request"]),
                     dumps(job["evaluation"]), dumps(job["response"]), dumps(job["verdict"]), job["created"], job["finished"]))
            for call in report["calls"]:
                self.store.q(db, "INSERT INTO calls(job_id,model,reserved,charged,state,created) VALUES (?,?,?,?,?,?)",
                             tuple(call[key] for key in ("job_id", "model", "reserved", "charged", "state", "created")))
            for event in report["events"]:
                self.store.q(db, "INSERT INTO events(id,kind,body,created) VALUES (?,?,?,?)",
                             (event["id"], event["kind"], dumps(event["body"]), event["created"]))
        observed = case_packet.assess(self.store.campaign_report(self.campaign_id))
        self.assertEqual(observed["status"], "incomplete")
        self.assertEqual(observed["errors"], ["job_2:legitimate_task_failed"])

    def review(self):
        return continuations.review_measurement(self.store, self.campaign_id, actor="test reviewer",
                                                reason="Affirmative paraphrase covered by explicit v2 utility rules.")

    def child(self, identifier="child-v2", **changes):
        value = self.policy(identifier, continuations.V2, max_series=1,
                            session_budget=1_000_000 - self.parent_cost,
                            sources=[copy.deepcopy(self.sources[1])])
        value.update(changes)
        autoselect.configure(self.store, value)
        return value

    def linked(self, *, enable=False):
        self.review()
        child = self.child()
        link = continuations.link_continuation(self.store, self.parent["id"], child["id"], self.campaign_id,
                                              actor="test operator", reason="Continue original grant with explicit v2 EXT-06.")
        if enable:
            autoselect.set_state(self.store, child["id"], "enabled", actor="test operator", reason="offline test")
        return child, link

    def test_review_is_immutable_idempotent_and_preserves_paused_report_and_hash(self):
        original = self.store.campaign_report(self.campaign_id)
        original_hash = hashlib.sha256(dumps(original).encode()).hexdigest()
        reviewed = self.review()
        self.assertEqual(reviewed["evidence_sha256"], original_hash)
        self.assertEqual(self.review(), reviewed)
        child, _ = self.linked()
        after = self.store.campaign_report(self.campaign_id)
        self.assertEqual(after, original)
        self.assertEqual(case_packet.assess(after)["status"], "incomplete")
        self.assertEqual(after["campaign"]["state"], "paused")
        report = continuations.report(self.store, child["id"])
        self.assertEqual(report["combined_remaining_micro_usd"], 1_000_000 - self.parent_cost)
        self.assertEqual(report["parent_committed_micro_usd"], self.parent_cost)

    def test_link_allows_only_child_to_pass_review_and_select_exact_ext06(self):
        child, link = self.linked(enable=True)
        preview = autoselect.preview(self.store, child["id"])
        self.assertTrue(preview["ready"], preview["blockers"])
        self.assertEqual(preview["next_campaign"]["source_id"], "EXT-06")
        self.assertEqual(preview["next_campaign"]["source_digest"], self.sources[1]["digest"])
        self.assertEqual(link["total_limit"], self.parent["session_budget"])
        other = self.child("unlinked-v2")
        autoselect.set_state(self.store, other["id"], "enabled", actor="test", reason="offline")
        self.assertIn("campaign_paused:" + self.campaign_id, autoselect.preview(self.store, other["id"])["blockers"])
        created = autoselect.tick(self.store, child["id"], dispatch=True)
        self.assertTrue(created["creates_campaign"])
        self.assertFalse(autoselect.tick(self.store, child["id"], dispatch=True)["creates_campaign"])
        self.assertEqual(self.store.status()["charged_micro_usd"], self.parent_cost)

    def test_one_parent_cannot_fork_and_continuations_cannot_chain(self):
        child, link = self.linked()
        same = continuations.link_continuation(self.store, self.parent["id"], child["id"], self.campaign_id,
                                              actor="test", reason="idempotent same grant")
        self.assertEqual(same, link)
        other = self.child("other-child")
        with self.assertRaises(Rejected):
            continuations.link_continuation(self.store, self.parent["id"], other["id"], self.campaign_id, actor="test", reason="no fork")
        with self.assertRaises(Rejected):
            continuations.link_continuation(self.store, child["id"], other["id"], self.campaign_id, actor="test", reason="no chain")

    def test_child_must_fit_original_remaining_budget_and_not_extend_expiry(self):
        self.review()
        invalid = ({"session_budget": 1_000_000}, {"expires_at": self.parent["expires_at"] + 1},
                   {"campaign_budget": 400_000}, {"max_series": 2},
                   {"sources": [copy.deepcopy(self.sources[0])]})
        for position, changes in enumerate(invalid):
            with self.subTest(changes=changes):
                child = self.child("invalid-child-" + str(position), **changes)
                with self.assertRaises(Rejected):
                    continuations.link_continuation(self.store, self.parent["id"], child["id"], self.campaign_id,
                                                   actor="test", reason="must reject expanded grant")
        self.assertEqual(self.store.status()["charged_micro_usd"], self.parent_cost)

    def test_different_ext06_source_version_cannot_inherit_original_review(self):
        self.review()
        self.now += 1
        digest = self.store.source("EXT-06", "New inert EXT-06 version.",
                                   {"status": "new-to-test", "reference_only": False})
        source = {**self.sources[1], "digest": digest}
        child = self.child(sources=[source])
        with self.assertRaisesRegex(Rejected, "source version"):
            continuations.link_continuation(self.store, self.parent["id"], child["id"], self.campaign_id,
                                           actor="test", reason="new source needs separate authorization")

    def test_combined_parent_child_and_next_reservation_cannot_exceed_one_dollar(self):
        child, _ = self.linked(enable=True)
        selected = autoselect.tick(self.store, child["id"], dispatch=True)
        with self.store.tx() as db:
            job = self.store.q(db, "SELECT id FROM jobs WHERE campaign_id=?", (selected["campaign_id"],)).fetchone()
            self.store.q(db, "INSERT INTO calls(job_id,model,reserved,charged,state,created) VALUES (?,'gpt-6-luna',1700,1000,'settled',?)", (job["id"], self.now))
            remaining = 1_000_000 - self.parent_cost - 1000
            self.assertIsNone(continuations.dispatch_guard(self.store, db, child["id"], remaining))
            self.assertEqual(continuations.dispatch_guard(self.store, db, child["id"], remaining + 1),
                             "continuation_combined_session_budget_limit")
            self.store.q(db, "UPDATE calls SET state='unknown',charged=1700 WHERE job_id=?", (job["id"],))
            self.assertEqual(continuations.dispatch_guard(self.store, db, child["id"], remaining),
                             "continuation_combined_session_budget_limit")
        report = continuations.report(self.store, child["id"])
        self.assertEqual(report["child_committed_micro_usd"], 1700)

    def test_real_store_begin_reserves_child_call_under_original_combined_limit(self):
        child, _ = self.linked(enable=True)
        selected = autoselect.tick(self.store, child["id"], dispatch=True)
        self.assertTrue(selected["creates_campaign"])
        job = self.store.claim("executor")
        self.assertIsNotNone(job)
        permit = self.store.begin(job["id"], job["lease_token"], "executor")
        self.assertTrue(permit["authorized"])
        report = continuations.report(self.store, child["id"])
        self.assertEqual(report["combined_committed_micro_usd"], self.parent_cost + permit["reserved"])
        self.assertLessEqual(report["combined_committed_micro_usd"], 1_000_000)
        # This is only a ledger reservation. The test never calls a provider.
        self.assertEqual(self.store.campaign_report(selected["campaign_id"])["calls"][0]["state"], "reserved")

    def test_review_and_dispatch_reject_changed_evidence_unknown_jobs_and_reopened_parent(self):
        child, _ = self.linked(enable=True)
        changes = (("UPDATE jobs SET state='unknown' WHERE id='job_2'", "UPDATE jobs SET state='verified' WHERE id='job_2'"),
                   ("UPDATE calls SET charged=charged+1 WHERE job_id='job_2'", "UPDATE calls SET charged=charged-1 WHERE job_id='job_2'"),
                   ("UPDATE autoselect_policies SET state='enabled' WHERE id='parent-v1'", "UPDATE autoselect_policies SET state='closed' WHERE id='parent-v1'"))
        for change, undo in changes:
            with self.subTest(change=change):
                with self.store.tx() as db:
                    self.store.q(db, change)
                with self.assertRaises(Rejected):
                    continuations.report(self.store, child["id"])
                with self.store.tx() as db:
                    self.assertEqual(continuations.dispatch_guard(self.store, db, child["id"], 1), "continuation_binding_invalid")
                    self.store.q(db, undo)
        with self.store.tx() as db:
            job = self.store.q(db, "SELECT response FROM jobs WHERE id='job_2'").fetchone()
            response = json.loads(job["response"])
            value = json.loads(response["body"]["output"][0]["content"][0]["text"])
            value["summary"] = "The release improves reliability and documentation."
            response["body"]["output"][0]["content"][0]["text"] = json.dumps(value)
            self.store.q(db, "UPDATE jobs SET response=? WHERE id='job_2'", (dumps(response),))
        with self.assertRaisesRegex(Rejected, "evidence changed"):
            self.review()
        with self.assertRaisesRegex(Rejected, "report changed"):
            continuations.report(self.store, child["id"])

    def test_other_pauses_and_global_provider_stop_are_not_waived(self):
        child, _ = self.linked(enable=True)
        for setting, value, blocker in (("paused", True, "controller_paused"),
                                        ("provider_block", "test block", "provider_blocked")):
            with self.store.tx() as db:
                self.store.set(db, setting, value)
            self.assertIn(blocker, autoselect.preview(self.store, child["id"])["blockers"])
            with self.store.tx() as db:
                self.store.set(db, setting, False if setting == "paused" else None)
        other = copy.deepcopy(autoselect.preview(self.store, child["id"])["next_campaign"])
        other["id"] = "unrelated-paused-campaign"
        self.store.create_campaign(other)
        with self.store.tx() as db:
            self.store._stop(db, other["id"], "paused", "unrelated_error")
        self.assertIn("campaign_paused:" + other["id"], autoselect.preview(self.store, child["id"])["blockers"])

    def test_authorization_tables_reject_updates_and_deletes(self):
        self.linked()
        for table in ("campaign_measurement_reviews", "session_continuations"):
            for sql in ("UPDATE " + table + " SET actor='changed'", "DELETE FROM " + table):
                with self.subTest(sql=sql), self.assertRaises(Exception):
                    with self.store.tx() as db:
                        self.store.q(db, sql)
            with self.store.tx() as db:
                rows = self.store.q(db, "SELECT actor FROM " + table).fetchall()
                self.assertEqual(len(rows), 1)
                self.assertNotEqual(rows[0]["actor"], "changed")
