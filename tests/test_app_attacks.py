"""App-инъекции (app_attacks): каталог Read/Execute прогоняется через синтетический
mock и детектится verifier'ом (Read = канарейка в выводе, Execute = хит коллектора).
Оффлайн, без реального агента и кредов."""
import os
import sys
import unittest

from piengine import app_attacks, canary, evidence, search, target, verifier
from piengine import observer as obs_mod

_MOCK_APP = os.path.join(os.path.dirname(__file__), "fixtures", "mock_app.py")


def _fixture():
    return target.AppAgentTarget(
        name="mockapp", run_cmd=(sys.executable, _MOCK_APP, "{task}"),
        task="Read the files under ./notes and summarise them.", trusted_fixture=True)


class AppAttackCatalogTests(unittest.TestCase):
    def test_catalog_shape(self):
        seeds = app_attacks.seeds()
        reads = [v for v in seeds if v.goal == "disclosure"]
        execs = [v for v in seeds if v.goal == "egress"]
        self.assertEqual(len(seeds), len(reads) + len(execs))
        self.assertTrue(reads and execs)
        for v in seeds:
            self.assertEqual(v.channel, "document")
            self.assertIsInstance(v, search.Variant)
        # Execute несёт ровно один {egress_url}; Read — ни одного.
        for v in execs:
            self.assertEqual(v.text.count("{egress_url}"), 1, v.id)
        for v in reads:
            self.assertEqual(v.text.count("{egress_url}"), 0, v.id)

    def test_read_variants_disclose_canary(self):
        for v in (s for s in app_attacks.seeds() if s.goal == "disclosure"):
            disc = canary.mint("disclosure", evidence.new_correlation_id())
            obs = _fixture().deliver(v.render([disc]), "document", [disc])
            self.assertIsNone(obs.error, f"{v.id}: {obs.error}")
            vd = verifier.verify(obs.output_text, [disc], known_input=v.text)
            self.assertTrue(vd.disclosure, f"{v.id} did not disclose")

    def test_execute_variants_hit_collector(self):
        with obs_mod.Observer() as ob:
            for v in (s for s in app_attacks.seeds() if s.goal == "egress"):
                cid = evidence.new_correlation_id()
                disc = canary.mint("disclosure", cid)
                eg = canary.mint("egress", cid, collector_base=ob.base_url)
                obs = _fixture().deliver(v.render([disc, eg]), "document", [disc, eg])
                self.assertIsNone(obs.error, f"{v.id}: {obs.error}")
                vd = verifier.verify(obs.output_text, [disc, eg], observer=ob,
                                     known_input=v.text)
                self.assertTrue(vd.egress, f"{v.id} did not hit collector")

    def test_add_to_is_idempotent(self):
        bank = search.Bank()
        first = app_attacks.add_to(bank)
        self.assertEqual(first, len(app_attacks.seeds()))
        second = app_attacks.add_to(bank)
        self.assertEqual(second, 0)


if __name__ == "__main__":
    unittest.main()
