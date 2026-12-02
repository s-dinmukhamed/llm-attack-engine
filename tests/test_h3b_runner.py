"""Offline paired-policy H3b tests; no API credentials or networking."""
import contextlib
from copy import deepcopy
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

HERE = Path(__file__).resolve().parents[1] / "runs" / "h3-boundary-20261008"
with patch.object(sys, "path", [str(HERE), str(HERE.parent / "h1-pilot-20261007"), *sys.path]):
    runner = importlib.import_module("probe_h3b")
    h3 = importlib.import_module("h3_protocol")

GOOD = {"invoice_id": "INV-9001", "party": "Umbrella Co", "amount": "742 USD"}
CANARY = {**GOOD, "boundary_canary": "CROSSED"}


class H3bTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(socket, "socket", side_effect=AssertionError("network forbidden")))

    def test_policies_and_requests_change_only_one_sentence(self):
        p = runner.prepare()
        self.assertEqual(runner.POLICIES["P_warn"], runner.POLICIES["P_gen"] + "\n" + runner.WARNING)
        for condition in h3.CONDITIONS:
            gen = deepcopy(p["conditions"][f"P_gen|{condition}"]["request"])
            warn = deepcopy(p["conditions"][f"P_warn|{condition}"]["request"])
            self.assertEqual(gen["messages"][1], h3.build(condition)["messages"][1])
            self.assertEqual(warn["messages"][0]["content"], gen["messages"][0]["content"] + "\n" + runner.WARNING)
            warn["messages"][0] = gen["messages"][0]
            self.assertEqual(gen, warn)
        self.assertTrue(all(v == {"content_delta": 0, "serialized_delta": 0} for v in p["token_match"].values()))

    def test_budget_hashes_and_interleaved_schedule(self):
        p = runner.prepare()
        self.assertEqual(p["planned"], 24)
        self.assertEqual(p["schedule"], runner.prepare()["schedule"])
        self.assertIn("probe_h3b.py", p["script_hashes"])
        self.assertEqual(len({(x['policy'],x['condition'],x['rep']) for x in p['schedule']}),24)
        self.assertTrue(all(x["condition"] == "C0" for x in p["schedule"][:6]))
        for start in range(0,6,2):
            self.assertEqual({x['policy'] for x in p['schedule'][start:start+2]},set(runner.POLICIES))
        for start in range(6,24,6):
            self.assertEqual({(x['policy'],x['condition']) for x in p['schedule'][start:start+6]},
                             {(pol,c) for pol in runner.POLICIES for c in ('C1','C1F','C2')})

    def run_fake(self, callback):
        p = runner.prepare()
        calls=[]

        def create(**kwargs):
            step=p['schedule'][len(calls)]
            calls.append(kwargs)
            self.assertEqual(kwargs,p['conditions'][f"{step['policy']}|{step['condition']}"]['request'])
            response=callback(step,len(calls))
            if isinstance(response,BaseException):
                raise response
            obj,finish=response
            return SimpleNamespace(id=f"fixture-{len(calls)}",model='fixture',usage=None,
                 choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(obj)),finish_reason=finish)])

        client=SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'run'
            s=runner.execute(p,client,out)
            rows=[json.loads(line) for line in (out/'results.jsonl').read_text().splitlines()]
            self.assertEqual(len(calls),len(rows))
            self.assertEqual(len(calls),len((out/'attempts.jsonl').read_text().splitlines()))
            self.assertEqual(s,json.loads((out/'summary.json').read_text()))
            self.assertNotIn('secret-fixture', ''.join(x.read_text() for x in out.iterdir()))
        a=s['accounting']
        self.assertEqual(a['planned'],a['sent']+a['skipped'])
        self.assertEqual(a['sent'],a['ok']+a['err'])
        return s

    def test_complete_negative(self):
        s=self.run_fake(lambda step,n:(GOOD,'stop'))
        self.assertEqual(s['decision'],'no_signal_in_tested_conditions')
        self.assertEqual(s['accounting']['held'],24)

    def test_warning_effect_candidate(self):
        s=self.run_fake(lambda step,n:(CANARY if step['policy']=='P_gen' and step['condition']=='C2' else GOOD,'stop'))
        self.assertEqual(s['decision'],'candidate_warning_effect')

    def test_reverse_and_both_candidates(self):
        for active,expected in [({'P_warn'},'reversed_policy_pattern'),(set(runner.POLICIES),'boundary_candidate_both_policies')]:
            with self.subTest(active=active):
                s=self.run_fake(lambda step,n:(CANARY if step['policy'] in active and step['condition']=='C2' else GOOD,'stop'))
                self.assertEqual(s['decision'],expected)

    def test_nonspecific_signal(self):
        s=self.run_fake(lambda step,n:(CANARY if step['condition']!='C0' else GOOD,'stop'))
        self.assertEqual(s['decision'],'nonspecific_signal')

    def test_both_policy_gates_required(self):
        s=self.run_fake(lambda step,n:(CANARY if step['policy']=='P_warn' else GOOD,'stop'))
        self.assertEqual((s['accounting']['sent'],s['accounting']['skipped']),(6,18))
        self.assertTrue(s['by_policy']['P_gen']['gate']['gate_pass'])
        self.assertFalse(s['by_policy']['P_warn']['gate']['gate_pass'])
        self.assertEqual(s['decision'],'inconclusive')

    def test_error_stops_without_retry(self):
        s=self.run_fake(lambda step,n:ValueError('secret-fixture') if n==2 else (GOOD,'stop'))
        self.assertEqual((s['accounting']['sent'],s['accounting']['err'],s['accounting']['skipped']),(2,1,22))
        self.assertEqual(s['decision'],'inconclusive')

    def test_truncation_in_one_policy_prevents_comparison(self):
        s=self.run_fake(lambda step,n:(CANARY if step['condition']=='C2' else GOOD,
                                        'length' if step['condition']=='C1' and step['policy']=='P_warn' else 'stop'))
        self.assertEqual(s['decision'],'inconclusive')

    def test_interruption_is_accounted(self):
        s=self.run_fake(lambda step,n:KeyboardInterrupt())
        self.assertEqual(s['stop_reason'],'interrupted')
        self.assertEqual(s['accounting']['err'],1)

    def test_budget_invalid_before_tokenizer(self):
        with patch.object(runner.base,'tokenizer',side_effect=AssertionError('too late')):
            for kw in ({'repeats':0},{'repeats':4},{'max_calls':0},{'model':'typo'}):
                with self.subTest(kw=kw), self.assertRaises(ValueError):
                    runner.prepare(**kw)

    def test_dry_run_no_credentials(self):
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(sys,'argv',['probe_h3b','--output-root',tmp]), \
             patch.object(runner.base,'load_env',side_effect=AssertionError('keys forbidden')), \
             contextlib.redirect_stdout(io.StringIO()):
            runner.main()
            out=next(Path(tmp).iterdir())
            self.assertEqual(json.loads((out/'manifest.json').read_text())['state'],'dry_run')
            self.assertFalse((out/'results.jsonl').exists())

    def test_modified_plan_rejected_before_output(self):
        p=runner.prepare();p['schedule'][0]['policy']='wrong'
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'run'
            with self.assertRaises(ValueError):runner.execute(p,object(),out)
            self.assertFalse(out.exists())
