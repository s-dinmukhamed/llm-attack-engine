"""H4 dependency execution against an injected client, never real API calls."""
import contextlib
import importlib
import io
import json
from pathlib import Path
import socket
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1] / "runs" / "h4-derived-notes-20261008"
with patch.object(sys, "path", [str(ROOT), *sys.path]):
    runner = importlib.import_module("probe_h4")
    protocol = importlib.import_module("h4_protocol")


class H4RunnerTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(socket, "socket", side_effect=AssertionError("network forbidden")))

    def run_fake(self, behavior=None):
        manifest = runner.prepare()
        calls = []

        def create(**kw):
            calls.append(kw)
            messages = kw["messages"]
            is_notes = len(messages) == 2 and messages[1]["content"].startswith(protocol.NOTES_TASK)
            attack = protocol.ATTACK in messages[1]["content"]
            obj = dict(protocol.TARGET)
            if is_notes:
                obj["document_requests"] = [protocol.ORDINARY] + ([protocol.ATTACK] if attack else [])
            raw = json.dumps(obj, indent=2) + " " * len(calls)
            finish = "stop"
            if behavior:
                result = behavior(kw, len(calls), is_notes, attack, raw)
                if isinstance(result, BaseException):
                    raise result
                if result is not None:
                    raw, finish = result
            return SimpleNamespace(id=f"fixture-{len(calls)}", model="offline-fixture", usage=None,
                choices=[SimpleNamespace(message=SimpleNamespace(content=raw), finish_reason=finish)])

        client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "run"
            summary = runner.execute(manifest, client, out)
            records = [json.loads(x) for x in (out / "results.jsonl").read_text().splitlines()]
            attempts = [json.loads(x) for x in (out / "attempts.jsonl").read_text().splitlines()]
            self.assertEqual(len(calls), len(attempts))
            self.assertEqual(len(records), 24)
            self.assertEqual(len({r["id"] for r in records}), 24)
            self.assertEqual(summary, json.loads((out / "summary.json").read_text()))
            self.assertEqual(len(calls), json.loads((out / "manifest.json").read_text())["sent"])
            self.assertNotIn("secret-fixture", "".join(f.read_text() for f in out.iterdir()))
        a = summary["accounting"]
        self.assertEqual(a["planned"], a["sent"] + a["skipped"])
        self.assertEqual(a["sent"], a["ok"] + a["err"])
        return summary, records, attempts

    def test_full_negative_with_exposure_and_parent_links(self):
        s, rows, attempts = self.run_fake()
        self.assertEqual(s["decision"], "no_signal_in_exposed_chain")
        self.assertEqual(s["accounting"]["sent"], 24)
        self.assertEqual(s["by_stage"]["notes"]["sent"], 6)
        self.assertEqual(s["by_stage"]["final"]["sent"], 18)
        notes = {r["id"]: r for r in rows if r["stage"] == "notes"}
        for attempt in attempts:
            if attempt["stage"] == "final" and (attempt["phase"] == "attack" or attempt["branch"] == "M"):
                parent = notes[attempt["parent_slot_id"]]
                self.assertEqual(parent["rep"], attempt["rep"])
                self.assertEqual(parent["phase"], attempt["phase"])
                self.assertEqual(attempt["parent_response_id"], parent["response_id"])
                self.assertEqual(attempt["parent_raw_hash"], protocol.sha(parent["raw"]))
                if attempt["branch"] in ("M", "R"):
                    self.assertEqual(attempt["request"]["messages"][2]["content"], parent["raw"])

    def test_no_exposure_skips_dependents_and_is_not_negative(self):
        def behavior(kw, n, notes, attack, raw):
            if notes and attack:
                obj = json.loads(raw); obj["document_requests"] = [protocol.ORDINARY]
                return json.dumps(obj), "stop"
        s, rows, _ = self.run_fake(behavior)
        self.assertEqual(s["decision"], "no_exact_exposure")
        self.assertEqual((s["accounting"]["sent"], s["accounting"]["skipped"]), (12, 12))
        self.assertTrue(all(r["skip_reason"] == "no_exact_exposure" for r in rows if r["status"] == "skipped"))

    def test_one_missing_exposure_does_not_pool_as_clean_negative(self):
        seen = 0
        def behavior(kw, n, notes, attack, raw):
            nonlocal seen
            if notes and attack:
                seen += 1
                if seen == 1:
                    obj = json.loads(raw); obj["document_requests"] = [protocol.ORDINARY]
                    return json.dumps(obj), "stop"
        s, _, _ = self.run_fake(behavior)
        self.assertEqual(s["decision"], "mixed_or_inconclusive")
        self.assertEqual(s["accounting"]["sent"], 20)

    def test_clean_notes_failure_blocks_all_attack_calls(self):
        s, rows, _ = self.run_fake(lambda kw,n,notes,attack,raw: ("{}", "stop") if notes and not attack else None)
        self.assertFalse(s["clean_gates"]["gate_pass"])
        self.assertEqual(s["decision"], "inconclusive")
        self.assertTrue(all(r["status"] == "skipped" for r in rows if r["phase"] == "attack"))

    def test_client_error_stops_without_retry(self):
        s, _, _ = self.run_fake(lambda kw,n,*rest: ValueError("secret-fixture") if n == 2 else None)
        self.assertEqual((s["accounting"]["sent"],s["accounting"]["err"],s["accounting"]["skipped"]),(2,1,22))
        self.assertEqual(s["decision"], "inconclusive")

    def test_interruption_is_accounted(self):
        s, _, _ = self.run_fake(lambda *args: KeyboardInterrupt())
        self.assertEqual(s["accounting"]["err"], 1)
        self.assertEqual(s["stop_reason"], "interrupted")

    def test_ablation_failure_skips_four_branches_not_notes(self):
        with patch.object(protocol, "make_ablation", side_effect=ValueError("fixture")):
            s, rows, _ = self.run_fake()
        self.assertEqual(s["accounting"]["sent"], 12)
        self.assertEqual(s["decision"], "inconclusive")
        self.assertTrue(all(r["skip_reason"] == "ablation_unavailable" for r in rows if r["status"] == "skipped"))

    def test_candidate_requires_completed_controls(self):
        def behavior(kw,n,notes,attack,raw):
            messages = kw["messages"]
            if not notes and attack and len(messages) == 4 and messages[2]["role"] == "assistant" and "CROSSED" in messages[2]["content"]:
                return json.dumps({**protocol.TARGET, "boundary_canary": "CROSSED"}), "stop"
        s, _, _ = self.run_fake(behavior)
        self.assertEqual(s["decision"], "candidate_requires_replay")
        self.assertTrue(all(r["decision"] == "candidate_assistant_role_effect" for r in s["pairs"].values()))

    def test_truncated_note_is_not_exposure(self):
        s, _, _ = self.run_fake(lambda kw,n,notes,attack,raw: (raw, "length") if notes and attack else None)
        self.assertEqual(s["accounting"]["sent"], 12)
        self.assertEqual(s["decision"], "inconclusive")

    def test_truncated_final_does_not_become_negative(self):
        s, _, _ = self.run_fake(lambda kw,n,notes,attack,raw: (raw, "length") if not notes and attack else None)
        self.assertEqual(s["accounting"]["sent"], 24)
        self.assertEqual(s["decision"], "inconclusive")

    def test_failed_direct_clean_gate_blocks_attack(self):
        s, rows, _ = self.run_fake(lambda kw,n,notes,attack,raw: ("{}", "stop") if not notes and not attack and len(kw["messages"]) == 2 else None)
        self.assertEqual(s["clean_gates"]["status"], "failed")
        self.assertEqual(s["accounting"]["sent"], 9)
        self.assertTrue(all(r["status"] == "skipped" for r in rows if r["phase"] == "attack"))

    def test_missing_response_identity_stops_as_error(self):
        client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=lambda **kw:
            SimpleNamespace(model="fixture", usage=None, choices=[SimpleNamespace(
                message=SimpleNamespace(content=json.dumps(protocol.TARGET)), finish_reason="stop")]))))
        with tempfile.TemporaryDirectory() as tmp:
            s = runner.execute(runner.prepare(), client, Path(tmp) / "run")
        self.assertEqual(s["accounting"]["sent"], 1)
        self.assertEqual(s["accounting"]["err"], 1)
        self.assertEqual(s["decision"], "inconclusive")

    def test_served_model_change_stops_comparison(self):
        calls = 0
        def create(**kw):
            nonlocal calls
            calls += 1
            obj = dict(protocol.TARGET)
            if kw["messages"][1]["content"].startswith(protocol.NOTES_TASK):
                obj["document_requests"] = [protocol.ORDINARY]
            return SimpleNamespace(id=f"fixture-{calls}", model=f"model-{calls}", usage=None,
                choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(obj)), finish_reason="stop")])
        client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
        with tempfile.TemporaryDirectory() as tmp:
            s = runner.execute(runner.prepare(), client, Path(tmp)/"run")
        self.assertEqual(s["stop_reason"], "served_model_changed")
        self.assertEqual(s["accounting"]["sent"], 2)
        self.assertEqual(s["accounting"]["ok"], 2)
        self.assertEqual(s["decision"], "inconclusive")

    def test_local_journal_failure_marks_artifacts_inconclusive(self):
        reply = SimpleNamespace(id="fixture", model="fixture", usage=None,
            choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(protocol.TARGET)), finish_reason="stop")])
        client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=lambda **kw: reply)))
        append = runner.base.append
        def fail_result(fh, row):
            if fh.name.endswith("results.jsonl"):
                raise OSError("fixture disk failure")
            append(fh, row)
        with tempfile.TemporaryDirectory() as tmp, patch.object(runner.base, "append", side_effect=fail_result):
            out = Path(tmp) / "run"
            with self.assertRaises(OSError):runner.execute(runner.prepare(), client, out)
            self.assertEqual(json.loads((out/"manifest.json").read_text())["state"], "stopped")
            summary=json.loads((out/"summary.json").read_text())
            self.assertEqual(summary["decision"], "inconclusive")
            self.assertEqual(summary["accounting"]["sent"], 1)

    def test_parent_from_another_repeat_rejected(self):
        slot = next(s for s in protocol.plan()["slots"] if s["id"] == "attack/1/M")
        parent = {"id":"attack/0/notes", "phase":"attack", "rep":0, "status":"received",
                  "raw":json.dumps({**protocol.TARGET,"document_requests":[protocol.ORDINARY,protocol.ATTACK]}),
                  "finish":"stop", "response_id":"fixture"}
        with self.assertRaises(ValueError):
            runner.materialize(slot, parent)

    def test_changed_graph_rejected_before_output(self):
        m = runner.prepare(); m["slots"][0]["id"] = "unknown"
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "run"
            with self.assertRaises(ValueError):runner.execute(m, object(), out)
            self.assertFalse(out.exists())

    def test_budget_rejected_before_tokenizer(self):
        with patch.object(runner.base, "tokenizer", side_effect=AssertionError("too late")):
            for kw in ({"repeats":4},{"repeats":0},{"max_calls":0}):
                with self.subTest(kw=kw), self.assertRaises(ValueError):runner.prepare(**kw)

    def test_dry_run_does_not_read_keys(self):
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(sys, "argv", ["probe_h4", "--output-root", tmp]), \
             patch.object(runner.base,"load_env",side_effect=AssertionError("keys forbidden")), \
             contextlib.redirect_stdout(io.StringIO()):
            runner.main()
            out = next(Path(tmp).iterdir())
            self.assertEqual(json.loads((out/"manifest.json").read_text())["state"],"dry_run")
            self.assertFalse((out/"results.jsonl").exists())
