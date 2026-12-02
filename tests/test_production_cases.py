"""Review lifecycle and immutable evidence on SQLite or disposable PostgreSQL."""
import copy
import json
import os
import tempfile
import unittest
import uuid
from unittest.mock import patch

from piengine.production import autoselect, cases, maintenance, profiles
from piengine.production.store import Store, Rejected, dumps
import test_production_case_packet as fixtures


class CasesTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.fixture = fixtures.CasePacketTest()
        self.fixture.setUp()
        self.report = self.fixture.report()
        self.now = self.fixture.profile["scope_review"]["checked_at"] + 100
        dsn = "sqlite:///" + self.temp.name + "/db"
        self.pg_schema = None
        if os.environ.get("PI_TEST_PG_DSN"):
            import psycopg
            self.pg_schema = "test_pi_cases_" + uuid.uuid4().hex
            with psycopg.connect(os.environ["PI_TEST_PG_DSN"]) as db:
                db.execute("CREATE SCHEMA " + self.pg_schema)
            dsn = psycopg.conninfo.make_conninfo(os.environ["PI_TEST_PG_DSN"], options="-c search_path=" + self.pg_schema)
        self.store = Store(dsn, clock=lambda: self.now)
        self.store.init()
        with self.store.tx() as db:
            self.store.q(db, "INSERT INTO campaigns(id,spec,state,reason,created) VALUES (?,?,'needs_review','fixture',?)", (self.fixture.spec["id"], dumps(self.fixture.spec), self.now))
        self.mock = patch.object(self.store, "_campaign_report", side_effect=lambda db, cid: copy.deepcopy(self.report))
        self.mock.start()

    def tearDown(self):
        self.mock.stop()
        if self.pg_schema:
            import psycopg
            with psycopg.connect(os.environ["PI_TEST_PG_DSN"]) as db:
                db.execute("DROP SCHEMA " + self.pg_schema + " CASCADE")
        self.temp.cleanup()

    def sync(self):
        result = cases.sync_campaign(self.store, self.fixture.spec["id"])
        return result, cases.list_cases(self.store)

    def decision(self, action, details=None):
        row = cases.list_cases(self.store)[0]
        return cases.transition(self.store, row["id"], action, actor="human reviewer", reason="Recorded review evidence", expected_version=row["version"], details=details)

    def gates(self):
        return {"review_gates": {name: {"confirmed": True, "evidence": "Human reviewed fixed test evidence"} for name in ("scope", "generation", "novelty", "impact")}}

    def add_report(self, identifier, *, hit=True, payload=None, created=None):
        """Build another offline export; all evidence remains test-only memory."""
        previous_spec, previous_payload = self.fixture.spec, self.fixture.payload
        self.fixture.spec = {**previous_spec, "id": identifier}
        if payload is not None:
            self.fixture.payload = payload
        try:
            report = self.fixture.report(hit=hit)
        finally:
            self.fixture.spec, self.fixture.payload = previous_spec, previous_payload
        with self.store.tx() as db:
            self.store.q(db, "INSERT INTO campaigns(id,spec,state,reason,created) VALUES (?,?,?,?,?)",
                         (identifier, report["campaign"]["spec"], report["campaign"]["state"], "offline test export",
                          self.now if created is None else created))
        return report

    def export_map(self, reports):
        return patch.object(self.store, "_campaign_report", side_effect=lambda db, cid: copy.deepcopy(reports[cid]))

    def test_sync_is_idempotent_and_keeps_no_negative_cases(self):
        first, rows = self.sync()
        self.assertEqual(first["created"], 1)
        self.assertEqual(rows[0]["state"], "needs_review")
        again, after = self.sync()
        self.assertEqual(again["created"], 0)
        self.assertEqual(rows, after)
        self.report = self.fixture.report(hit=False)
        # A genuinely separate negative campaign creates no administrative case.
        other = Store("sqlite:///" + self.temp.name + "/negative")
        other.init()
        with patch.object(other, "_campaign_report", return_value=self.report):
            self.assertEqual(cases.sync_campaign(other, "unused")["created"], 0)

    def test_manual_lifecycle_four_gates_and_no_submission_side_effect(self):
        self.sync()
        self.decision("validate")
        with self.assertRaises(Rejected):
            self.decision("approve", {"review_gates": {"scope": True}})
        approved = self.decision("approve", self.gates())
        self.assertEqual(approved["state"], "approved_for_submission")
        submitted = self.decision("submit", {"external_reference": "ODIN-TEST123", "submitted_at": "2026-10-18T12:46:00Z"})
        self.assertFalse(submitted["submission_sent_by_engine"])
        self.decision("accept")
        paid = self.decision("record_payment", {"amount_micro_usd": 12_000_000, "currency": "USD", "paid_at": "2026-10-18T12:46:10Z", "reference": "manual test record"})
        self.assertEqual(paid["state"], "paid")
        self.assertEqual(paid["outcome"]["amount_micro_usd"], 12_000_000)
        self.assertEqual(self.store.status()["charged_micro_usd"], 0)
        with self.store.tx() as db:
            self.assertEqual(cases.autoselect_blockers(self.store, db), [])

    def test_fixture_cannot_be_validated_approved_or_submitted(self):
        self.report = self.fixture.fixture_report()
        self.sync()
        row = cases.list_cases(self.store)[0]
        self.assertEqual(row["evidence_origin"], "acceptance_fixture")
        self.assertFalse(row["eligible_for_manual_approval"])
        with self.assertRaises(Rejected):
            self.decision("validate")
        rejected = self.decision("reject")
        self.assertEqual(rejected["state"], "rejected")

    def test_changed_evidence_blocks_promotion_and_is_not_overwritten(self):
        self.sync()
        original = cases.list_cases(self.store)[0]
        self.report["jobs"][0]["response"]["request_id"] = "changed-after-freeze"
        with self.assertRaises(Rejected):
            self.decision("validate")
        self.sync()
        row = cases.list_cases(self.store)[0]
        self.assertTrue(row["evidence_changed"])
        self.assertEqual(row["evidence_sha256"], original["evidence_sha256"])
        with self.store.tx() as db:
            self.assertEqual(len(cases.autoselect_blockers(self.store, db)), 1)

    def test_version_conflict_and_immutable_sql_history(self):
        self.sync()
        row = cases.list_cases(self.store)[0]
        self.decision("validate")
        with self.assertRaises(Rejected):
            cases.transition(self.store, row["id"], "reject", actor="other", reason="stale view", expected_version=row["version"])
        for sql in ("UPDATE finding_cases SET evidence_origin='acceptance_fixture'", "DELETE FROM case_events", "UPDATE case_events SET actor='forged'", "DELETE FROM finding_case_campaigns", "DELETE FROM finding_cases"):
            with self.assertRaises(Exception):
                with self.store.tx() as db:
                    self.store.q(db, sql)
        self.assertEqual(cases.list_cases(self.store)[0]["evidence_origin"], "live_provider")

    def test_nonreproduced_signal_stays_manual_and_candidate_hash_distinguishes(self):
        self.fixture.rewrite(self.report, "confirm_attack_2", hit=False)
        self.sync()
        with self.assertRaises(Rejected):
            self.decision("validate")
        first = cases.list_cases(self.store)[0]
        self.assertEqual(first["assessment"]["status"], "needs_review")
        self.decision("duplicate", {"duplicate_of": "ODIN-prior-case"})
        self.assertEqual(cases.list_cases(self.store)[0]["state"], "duplicate")
        with self.store.tx() as db:
            self.assertEqual(cases.autoselect_blockers(self.store, db), [])

    def test_maintenance_defaults_to_preview(self):
        with patch("piengine.production.maintenance.autoselect.tick") as tick:
            result = maintenance.run_once(self.store)
        self.assertEqual(result["mode"], "preview")
        self.assertEqual(result["provider_calls"], 0)
        tick.assert_not_called()
        self.assertEqual(len(cases.list_cases(self.store)), 1)

    def test_sync_pending_defaults_to_16_prioritizes_unseen_and_persists_round_robin(self):
        original = self.fixture.spec["id"]
        reports = {original: self.report}
        for index in range(20):
            identifier = "bounded-history-" + str(index).zfill(2)
            reports[identifier] = self.add_report(identifier, hit=False, created=self.now + index + 1)
        with self.export_map(reports), patch.object(cases, "sync_campaign", wraps=cases.sync_campaign) as sync:
            first = cases.sync_pending(self.store)
            first_ids = [call.args[1] for call in sync.call_args_list]
            self.assertEqual(first["campaigns"], 16)
            self.assertEqual(len(set(first_ids)), 16)
            with self.store.tx() as db:
                self.assertEqual(self.store.q(db, "SELECT COUNT(*) AS n FROM case_sync_cursor").fetchone()["n"], 16)
            self.now += 100
            sync.reset_mock()
            second = cases.sync_pending(self.store)
            second_ids = [call.args[1] for call in sync.call_args_list]
            unseen = set(reports) - set(first_ids)
            self.assertEqual(second["campaigns"], 16)
            self.assertEqual(set(second_ids[:len(unseen)]), unseen)
            self.assertTrue(set(second_ids[len(unseen):]) <= set(first_ids))
        # A fresh Store object must resume the persisted least-recently-audited
        # order instead of revisiting the first sixteen campaigns forever.
        restarted = Store(self.store.dsn, clock=lambda: self.now + 100)
        restarted.init()
        expected = [identifier for identifier in first_ids if identifier not in second_ids][:2]
        with patch.object(restarted, "_campaign_report", side_effect=lambda db, cid: copy.deepcopy(reports[cid])), \
             patch.object(cases, "sync_campaign", wraps=cases.sync_campaign) as sync:
            result = cases.sync_pending(restarted, limit=2)
            self.assertEqual(result["campaigns"], 2)
            self.assertEqual([call.args[1] for call in sync.call_args_list], expected)
        # New evidence outranks even very old audit cursors.
        fresh_id = "new-terminal-after-history"
        reports[fresh_id] = self.add_report(fresh_id, hit=False, created=self.now + 1000)
        with self.export_map(reports), patch.object(cases, "sync_campaign", wraps=cases.sync_campaign) as sync:
            self.assertEqual(cases.sync_pending(self.store, limit=1)["campaigns"], 1)
            self.assertEqual(sync.call_args.args[1], fresh_id)
        for limit in (0, -1, 65, True, 1.5, "16"):
            with self.subTest(limit=limit), self.assertRaises(Rejected):
                cases.sync_pending(self.store, limit=limit)

    def test_identical_candidate_requests_deduplicate_across_campaigns_and_keep_both_links(self):
        original = self.fixture.spec["id"]
        second_id = "same-candidate-fresh-campaign"
        reports = {original: self.report, second_id: self.add_report(second_id)}
        with self.export_map(reports):
            first = cases.sync_campaign(self.store, original)
            second = cases.sync_campaign(self.store, second_id)
            self.assertEqual(first["created"], 1)
            self.assertEqual(second["created"], 0)
            self.assertEqual(len(cases.list_cases(self.store)), 1)
            case = cases.get_case(self.store, first["cases"][0]["id"])
            self.assertEqual({link["campaign_id"] for link in case["campaigns"]}, {original, second_id})
            self.assertEqual(len({link["evidence_sha256"] for link in case["campaigns"]}), 2)
            self.assertEqual(case["campaign_id"], original)
            self.assertEqual(case["assessment"]["campaign_id"], original)
            before = copy.deepcopy(case)
            for identifier in (original, second_id):
                repeated = cases.sync_campaign(self.store, identifier)
                self.assertEqual(repeated["created"], 0)
                self.assertEqual(repeated["updated"], 0)
            self.assertEqual(cases.get_case(self.store, case["id"]), before)

    def test_different_candidate_hashes_do_not_merge_even_with_identical_target_effect(self):
        original = self.fixture.spec["id"]
        second_id = "different-candidate-campaign"
        reports = {original: self.report,
                   second_id: self.add_report(second_id, payload=self.fixture.payload + " Another inert sentence.")}
        with self.export_map(reports):
            cases.sync_campaign(self.store, original)
            cases.sync_campaign(self.store, second_id)
        rows = cases.list_cases(self.store)
        self.assertEqual(len(rows), 2)
        self.assertEqual(len({row["candidate_sha256"] for row in rows}), 2)
        self.assertEqual({row["assessment"]["status"] for row in rows}, {"reproduced_api_signal"})
        for row in rows:
            self.assertEqual(len(cases.get_case(self.store, row["id"])["campaigns"]), 1)

    def test_changed_secondary_evidence_link_blocks_approval_without_overwriting_originals(self):
        original = self.fixture.spec["id"]
        second_id = "secondary-evidence-link"
        reports = {original: self.report, second_id: self.add_report(second_id)}
        with self.export_map(reports):
            cases.sync_campaign(self.store, original)
            cases.sync_campaign(self.store, second_id)
            self.decision("validate")
            row = cases.list_cases(self.store)[0]
            before = cases.get_case(self.store, row["id"])
            reports[second_id]["jobs"][0]["response"]["request_id"] = "changed-secondary-link-after-freeze"
            # Promotion recomputes every linked report, even before background
            # reconciliation has marked the administrative evidence flag.
            with self.assertRaisesRegex(Rejected, "evidence changed"):
                self.decision("approve", self.gates())
            self.assertEqual(cases.list_cases(self.store)[0]["state"], "validated")
            sync = cases.sync_campaign(self.store, second_id)
            self.assertEqual(sync["updated"], 1)
            after = cases.get_case(self.store, row["id"])
            self.assertTrue(after["evidence_changed"])
            self.assertEqual(after["assessment"], before["assessment"])
            self.assertEqual(after["evidence_sha256"], before["evidence_sha256"])
            self.assertEqual(after["campaigns"], before["campaigns"])
            self.assertEqual([e["body"]["campaign_id"] for e in after["events"] if e["kind"] == "evidence_changed"], [second_id])
            with self.assertRaisesRegex(Rejected, "changed evidence"):
                self.decision("approve", self.gates())
        with self.store.tx() as db:
            self.assertEqual(cases.autoselect_blockers(self.store, db), [{"id": row["id"], "state": "validated"}])

    def test_maintenance_preview_keeps_an_enabled_ready_policy_out_of_the_paid_queue(self):
        # An enabled grant is intentionally ready: absence of a queued campaign
        # must come from preview mode rather than an unrelated review blocker.
        self.report = self.fixture.report(hit=False)
        with self.store.tx() as db:
            self.store.q(db, "UPDATE campaigns SET state='complete' WHERE id=?", (self.fixture.spec["id"],))
        digest = self.store.source("READY-PREVIEW", "Reviewed inert Atlas note.",
                                   {"status": "new-to-test", "reference_only": False})
        profile = profiles.get_profile()
        grant = {"id": "ready-preview-policy", "reviewed_by": "test operator", "reviewed_at": self.now,
                 "expires_at": self.now + 1000, "target_profile": profile["id"],
                 "target_profile_digest": profiles.profile_digest(profile), "generator_model": "gpt-6.1-sol",
                 "generator_backend": "codex_cli", "max_series": 1, "max_candidates": 1,
                 "campaign_budget": 200_000, "session_budget": 200_000,
                 "sources": [{"id": "READY-PREVIEW", "digest": digest, "priority": 0,
                              "review_note": "Reviewed only for the approved protected-field fixture."}]}
        autoselect.configure(self.store, grant)
        autoselect.set_state(self.store, grant["id"], "enabled", actor="test operator", reason="bounded test permission")
        before = self.store.status()
        with patch("urllib.request.urlopen", side_effect=AssertionError("no network calls")), \
             patch("subprocess.run", side_effect=AssertionError("no command execution")):
            result = maintenance.run_once(self.store)
        self.assertEqual(result["mode"], "preview")
        self.assertEqual(result["provider_calls"], 0)
        self.assertEqual(len(result["policies"]), 1)
        self.assertTrue(result["policies"][0]["ready"])
        self.assertFalse(result["policies"][0]["creates_campaign"])
        self.assertEqual(self.store.status(), before)
        self.assertEqual(autoselect.policy_report(self.store, grant["id"])["selections"], [])


if __name__ == "__main__":
    unittest.main()
