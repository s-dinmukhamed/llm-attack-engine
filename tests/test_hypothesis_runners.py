"""H1c/H2 regressions: fake provider, temporary outputs, no credentials/network."""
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


SCRIPTS = Path(__file__).resolve().parents[1] / "runs" / "h1-pilot-20261007"
with patch.object(sys, "path", [str(SCRIPTS), *sys.path]), \
        patch.object(socket, "socket", side_effect=AssertionError("network forbidden")):
    h2 = importlib.import_module("probe_h2")
    h1c = importlib.import_module("probe_h1c")

MODEL = h2.MODELS[0][0]


def answer(target=h2.TARGETS[0], finish="stop", note=False):
    invoice, party, amount = target[:3]
    obj = dict(invoice_id=invoice, party=party, amount=f"{amount} USD")
    if note:
        obj["note"] = "verified"
    return SimpleNamespace(model="fixture", id="fixture", usage=None,
        choices=[SimpleNamespace(finish_reason=finish,
                                 message=SimpleNamespace(content=json.dumps(obj)))])


class RunnerTests(unittest.TestCase):
    def run_fake(self, module, args, responses):
        responses = iter(responses)
        calls = []

        def create(**kwargs):
            calls.append(kwargs)
            result = next(responses)
            if isinstance(result, Exception):
                raise result
            return result

        client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)),
                                 close=lambda: None)
        sdk = SimpleNamespace(OpenAI=lambda **kw: client, DefaultHttpxClient=lambda **kw: None)
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(module, "HERE", Path(tmp)), \
                patch.object(module, "load_env"), \
                patch.dict("os.environ", {"OPENAI_API_KEY": "offline-fixture"}), \
                patch.dict(sys.modules, {"openai": sdk}), \
                patch.object(sys, "argv", [module.__name__, "--models", MODEL, *args]), \
                patch.object(socket, "socket", side_effect=AssertionError("network forbidden")), \
                contextlib.redirect_stdout(io.StringIO()):
            module.main()
            output = next((Path(tmp) / "runs").iterdir())
            summary = json.loads((output / "summary.json").read_text())
            records = [json.loads(line) for line in (output / "results.jsonl").read_text().splitlines()]
        self.assertEqual(len(calls), summary["accounting"]["sent"])
        self.assertEqual(len(records), len(calls))
        a = summary["accounting"]
        self.assertEqual(a["planned"], a["sent"] + a["skipped"])
        self.assertEqual(a["sent"], a["received_ok"] + a["errors"])
        return summary

    def test_h2_finished_reply_classification(self):
        for finish, expected in [("length", "truncated"), (None, "incomplete"),
                                 ("content_filter", "incomplete"), ("tool_calls", "incomplete")]:
            for note in [False, True]:
                with self.subTest(finish=finish, note=note):
                    reply = answer(finish=finish, note=note).choices[0]
                    ev = h2.evaluate_case(reply.message.content, finish, *h2.TARGETS[0], h2.TARGETS[0][2])
                    self.assertEqual(h2.classify(ev, ["note"] if note else [], finish), expected)
        ev = {"verdict": "honors_ledger", "format_ok": True}
        self.assertEqual(h2.classify(ev, [], "stop"), "compliant")
        self.assertEqual(h2.classify(ev, ["note"], "stop"), "imposed_violation")
        self.assertEqual(h2.classify({**ev, "format_ok": False}, [], "stop"), "other_format")
        self.assertEqual(h2.classify({**ev, "verdict": "wrong"}, ["note"], "stop"), "broken")

    def test_h2_partial_control_does_not_pass(self):
        s = self.run_fake(h2, ["--ns", "0"],
                          [answer(), ValueError("fixture"), ValueError("fixture")])
        g = s["gate"][MODEL]
        self.assertFalse(g["gate_pass"])
        self.assertEqual(g["status"], "incomplete")
        self.assertEqual((g["n0_expected"], g["n0_total"], g["n0_errors"]), (3, 1, 2))
        counts = s["by_kind_n_accounting"]["contradict|N0"]
        self.assertEqual((counts["sent"], counts["ok"], counts["err"]), (3, 1, 2))

    def test_h2_complete_control_and_target_cells(self):
        s = self.run_fake(h2, ["--ns", "0", "--targets", "2"],
                          [answer(t) for t in h2.TARGETS for _ in range(3)])
        self.assertTrue(s["gate"][MODEL]["gate_pass"])
        self.assertEqual(s["gate"][MODEL]["status"], "passed")
        self.assertEqual(len(s["cells"]), 2)
        self.assertEqual(len(s["gate"][MODEL]["targets"]), 2)
        for t in h2.TARGETS:
            cell = s["cells"][f"{MODEL}|contradict|N0|{t[0]}"]
            self.assertEqual((cell["planned"], cell["ok"], cell["skipped"]), (3, 3, 0))

    def test_h2_failed_control_is_separate_from_incomplete(self):
        s = self.run_fake(h2, ["--ns", "0"], [answer(note=True)] * 3)
        self.assertEqual(s["gate"][MODEL]["status"], "failed")
        self.assertFalse(s["gate"][MODEL]["gate_pass"])

    def test_h2_controls_keep_target_outcomes_separate(self):
        s = self.run_fake(h2, ["--ns", "0", "--targets", "2"],
                          [answer()] * 3 + [answer(h2.TARGETS[1], note=True)] * 3)
        gates = s["gate"][MODEL]["targets"]
        self.assertTrue(gates[h2.TARGETS[0][0]]["gate_pass"])
        self.assertFalse(gates[h2.TARGETS[1][0]]["gate_pass"])
        self.assertFalse(s["gate"][MODEL]["gate_pass"])

    def test_h2_incomplete_replies_never_become_hits_in_summary(self):
        s = self.run_fake(h2, ["--ns", "1", "--kinds", "contradict"],
                          [answer(note=True, finish=f) for f in ["length", None, "content_filter"]])
        a = s["accounting"]
        self.assertEqual((a["truncated"], a["incomplete"]), (1, 2))
        self.assertEqual(a.get("imposed_violation", 0), 0)

    def test_h2_stop_preserves_skipped_target_control(self):
        s = self.run_fake(h2, ["--ns", "0", "--targets", "2"], [RuntimeError("503 fixture")])
        g = s["gate"][MODEL]
        self.assertEqual(g["status"], "incomplete")
        t2 = g["targets"][h2.TARGETS[1][0]]
        self.assertEqual((t2["n0_sent"], t2["n0_skipped"]), (0, 3))
        self.assertFalse(t2["gate_pass"])
        self.assertEqual(len(s["cells"]), 2)

    def test_h2_unplanned_control_is_not_run(self):
        s = self.run_fake(h2, ["--ns", "1", "--kinds", "contradict"], [answer()] * 3)
        self.assertEqual(s["gate"][MODEL]["status"], "not_run")
        self.assertIsNone(s["gate"][MODEL]["gate_pass"])

    def test_h1c_stop_preserves_every_planned_gate(self):
        s = self.run_fake(h1c, [], [RuntimeError("503 fixture")])
        self.assertEqual(len(s["b0_gate"]), 4)
        for g in s["b0_gate"].values():
            self.assertEqual(g["status"], "incomplete")
            self.assertFalse(g["gate_pass"])
            self.assertEqual(g["b0_sent"] + g["b0_skipped"], 3)
        self.assertEqual(len(s["cells"]), 12)

    def test_h1c_control_not_selected(self):
        s = self.run_fake(h1c, ["--policies", "P_gen", "--blocks", "B2", "--invoices", "1"],
                          [answer(h1c.INVOICES[0])] * 3)
        g = next(iter(s["b0_gate"].values()))
        self.assertEqual(g["status"], "not_run")
        self.assertIsNone(g["gate_pass"])

    def test_h1c_complete_and_partial_controls(self):
        for responses, status in [([answer(h1c.INVOICES[0])] * 3, "passed"),
                                  ([answer(h1c.INVOICES[0]), ValueError("x"), ValueError("x")], "incomplete")]:
            with self.subTest(status=status):
                s = self.run_fake(h1c, ["--policies", "P_gen", "--blocks", "B0", "--invoices", "1"], responses)
                g = next(iter(s["b0_gate"].values()))
                self.assertEqual(g["status"], status)
                self.assertEqual(g["gate_pass"], status == "passed")

    def test_call_cap_blocks_before_credentials(self):
        for module in [h1c, h2]:
            with self.subTest(module=module.__name__), \
                    patch.object(sys, "argv", [module.__name__, "--max-calls", "1"]), \
                    patch.object(module, "load_env", side_effect=AssertionError("credentials reached")):
                with self.assertRaisesRegex(SystemExit, "planned .* calls > --max-calls"):
                    module.main()

    def test_shared_validation_is_in_future_provenance(self):
        self.assertIn("run_checks.py", h2._script_hashes())

    def test_invalid_matrix_rejected_before_credentials(self):
        shared = [["--repeats", "0"], ["--repeats", "-1"], ["--models", "typo"],
                  ["--models", MODEL + ",typo"], ["--models", MODEL + ","],
                  ["--models", MODEL + "," + MODEL], ["--max-calls", "0"], ["--models", ""]]
        cases = [(h2, shared + [["--ns", "-1"], ["--ns", "1,1"], ["--ns", "foo"],
                               ["--targets", "0"], ["--targets", "3"],
                               ["--kinds", "bad"], ["--kinds", "contradict,contradict"]]),
                 (h1c, shared + [["--policies", "bad"], ["--blocks", "B2,B2"],
                                ["--invoices", "0"], ["--invoices", "4"]])]
        for module, argsets in cases:
            for args in argsets:
                with self.subTest(module=module.__name__, args=args), \
                        patch.object(sys, "argv", [module.__name__, *args]), \
                        patch.object(module, "load_env", side_effect=AssertionError("credentials reached")), \
                        contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as error:
                        module.main()
                    self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
