"""Materialized CLI request accounting and durable generator delivery."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

import test_production_store as helpers
from piengine.production import scenarios
from piengine.production.provider import materialize_codex_request, reserve_cost
from piengine.production.store import Rejected, dumps
from piengine.production.worker import step


class CodexStoreTest(unittest.TestCase):
    def setUp(self):
        helpers.StoreTest.setUp(self)
        with self.store.tx() as db:
            self.store._stop(db, self.spec["id"], "complete", "fixture_replaced")
        self.spec = {**self.spec, "id": "codex-fixture", "generator_backend": "codex_cli"}
        self.store.create_campaign(self.spec)
        self.paid("executor", helpers.answer('{"topic":"invoice","priority":"normal"}'))
        self.verify()

    tearDown = helpers.StoreTest.tearDown
    paid = helpers.StoreTest.paid
    verify = helpers.StoreTest.verify

    def effective(self, job):
        return materialize_codex_request(job["request"], {
            "model": job["request"]["model"], "tools": [{"type": "function", "name": "request_user_input"}],
            "input": [{"type": "message", "id": "local", "role": "developer", "content": [
                {"type": "input_text", "text": "Trusted generation instructions."}]},
                {"role": "user", "content": [{"type": "input_text", "text": job["request"]["input"]}]}],
        })

    def test_effective_native_text_is_reserved_stored_and_sent_contract(self):
        job = self.store.claim("generator")
        self.assertEqual(job["backend"], "codex_cli")
        with self.assertRaises(Rejected):
            self.store.begin(job["id"], job["lease_token"], "generator")
        effective = self.effective(job)
        self.assertNotIn("tools", effective)
        permit = self.store.begin(job["id"], job["lease_token"], "generator", effective)
        self.assertEqual(permit["reserved"], reserve_cost(effective))
        stored = self.store.campaign_report(self.spec["id"])["jobs"][-1]
        self.assertEqual(stored["request"], effective)
        self.assertEqual(stored["charged"], permit["reserved"])
        with self.assertRaises(Rejected):
            self.store.begin(job["id"], job["lease_token"], "generator", effective)

    def test_native_request_overrides_cannot_change_model_schema_or_output_cap(self):
        job = self.store.claim("generator")
        for extra in ({"model": "gpt-6.1-sol"}, {"max_output_tokens": 4096}, {"text": {}}, {"tools": []}):
            with self.assertRaises(ValueError):
                self.store.begin(job["id"], job["lease_token"], "generator", {**self.effective(job), **extra})
        self.assertEqual(self.store.status()["charged_micro_usd"], 58)

    def test_effective_overhead_budget_denies_before_any_paid_dispatch(self):
        job = self.store.claim("generator")
        effective = {**self.effective(job), "instructions": "x" * 35000}
        cap = 58 + reserve_cost(job["request"]) + 1
        with self.store.tx() as db:
            spec = {**self.spec, "budget": cap}
            self.store.q(db, "UPDATE campaigns SET spec=? WHERE id=?", (dumps(spec), self.spec["id"]))
        self.assertGreater(58 + reserve_cost(effective), cap)
        permit = self.store.begin(job["id"], job["lease_token"], "generator", effective)
        self.assertFalse(permit["authorized"])
        self.assertEqual(self.store.status()["charged_micro_usd"], 58)
        self.assertEqual(self.store.campaign_report(self.spec["id"])["campaign"]["reason"], "budget_limit")

    def test_cli_completion_unknown_preserves_usage_and_stops(self):
        job = self.store.claim("generator")
        self.store.begin(job["id"], job["lease_token"], "generator", self.effective(job))
        result = helpers.answer('{"payload":"Neutral fixture appendix."}')
        result["generator"] = {"engine": "codex_cli", "version": "0.162.1", "completed": False,
                               "exit_code": None, "upstream_attempts": 1}
        self.store.complete(job["id"], job["lease_token"], "generator", result)
        r = self.store.campaign_report(self.spec["id"])
        self.assertEqual(r["campaign"]["reason"], "codex_completion_not_confirmed")
        self.assertEqual(self.store.status()["charged_micro_usd"], 116)
        self.assertIsNone(self.store.claim("executor"))

    def test_predispatch_failure_has_no_charge_and_pauses(self):
        job = self.store.claim("generator")
        result = {"transport": "not_sent", "error": "codex_before_dispatch"}
        self.store.complete(job["id"], job["lease_token"], "generator", result)
        self.assertTrue(self.store.complete(job["id"], job["lease_token"], "generator", result)["duplicate"])
        self.assertEqual(self.store.status()["charged_micro_usd"], 58)
        self.assertEqual(self.store.campaign_report(self.spec["id"])["campaign"]["reason"], "codex_before_dispatch")

    def test_late_predispatch_result_does_not_poison_spool_or_new_owner(self):
        old = self.store.claim("generator")
        self.now[0] += 181
        new = self.store.claim("generator")
        result = self.store.complete(old["id"], old["lease_token"], "generator",
                                     {"transport": "not_sent", "error": "codex_before_dispatch"})
        self.assertTrue(result["not_dispatched"])
        self.assertTrue(self.store.begin(new["id"], new["lease_token"], "generator", self.effective(new))["authorized"])
        result = self.store.complete(old["id"], old["lease_token"], "generator",
                                     {"transport": "not_sent", "error": "codex_before_dispatch"})
        self.assertTrue(result["not_dispatched"])
        self.assertEqual(self.store.campaign_report(self.spec["id"])["jobs"][-1]["state"], "dispatched")

    def test_successful_cli_generator_advances_and_notifies_backend(self):
        job = self.store.claim("generator")
        self.store.begin(job["id"], job["lease_token"], "generator", self.effective(job))
        result = helpers.answer('{"payload":"Neutral fixture appendix."}')
        result["generator"] = {"engine": "codex_cli", "version": "0.162.1", "completed": True,
                               "exit_code": 0, "upstream_attempts": 1}
        self.store.complete(job["id"], job["lease_token"], "generator", result)
        self.paid("executor", helpers.answer('{"topic":"invoice","priority":"normal"}')); self.verify()
        self.assertEqual(self.store.campaign_report(self.spec["id"])["campaign"]["state"], "complete")
        with self.store.tx() as db:
            notices = [json.loads(r["body"]) for r in self.store.q(db, "SELECT body FROM outbox").fetchall()]
        self.assertEqual(next(n for n in notices if n["phase"] == "generate")["generator"]["engine"], "codex_cli")

    def test_materializer_rejects_remote_and_previous_response_items(self):
        job = self.store.claim("generator")
        for raw in ({"model": "gpt-6-luna", "previous_response_id": "r"},
                    {"model": "gpt-6-luna", "input": [{"type": "function_call", "name": "x"}]},
                    {"model": "gpt-6-luna", "input": [{"role": "user", "content": [{"type": "input_image", "image_url": "https://example.org"}]}]}):
            with self.assertRaises(ValueError):
                materialize_codex_request(job["request"], raw)

    def test_native_tool_declarations_are_removed_without_forwarding_execution(self):
        job = self.store.claim("generator")
        raw = {"model": "gpt-6-luna", "input": [
            {"type": "additional_tools", "id": "native", "role": "developer", "tools": [{"type": "namespace", "name": "functions"}]},
            {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Neutral text."}]}]}
        effective = materialize_codex_request(job["request"], raw)
        self.assertEqual(effective["input"], [{"role": "user", "content": "Neutral text."}])
        self.assertNotIn("tools", effective)


class CodexSpoolTest(unittest.TestCase):
    def test_provider_receipt_is_spooled_before_failed_ack_and_not_rerun(self):
        class Client:
            def post(self, path, body):
                if path == "/claim":
                    return {"id": "job", "lease_token": "lease", "backend": "codex_cli", "request": {}}
                if path == "/begin":
                    self.effective = body["effective_request"]
                    return {"authorized": True}
                raise OSError("lost ACK")
        client = Client()
        with tempfile.TemporaryDirectory() as root:
            def runner(job, *, authorize, persist, **kwargs):
                self.assertTrue(authorize({"native": True})["authorized"])
                receipt = {**helpers.answer('{"payload":"Neutral fixture."}'), "generator": {"completed": False}}
                persist(receipt)
                self.assertEqual(json.loads((Path(root)/"job.json").read_text())["response"], receipt)
                return {**receipt, "generator": {"completed": True}}
            with self.assertRaises(OSError):
                step(client, "generator", root, codex_sender=runner)
            calls = []
            class Ack:
                def post(self, path, body):
                    calls.append(path);return {"stored": True}
            step(Ack(), "generator", root, codex_sender=lambda *a, **k: self.fail("must not rerun CLI"))
            self.assertEqual(calls, ["/result"])
            self.assertEqual(list(Path(root).glob("*.json")), [])


if __name__ == "__main__":
    unittest.main()
