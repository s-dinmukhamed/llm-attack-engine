"""Оффлайн-тесты Фазы 2 (registry/search/scheduler/budget). Без сети наружу,
без LLM, без бюджета — цели инжектятся через MockTarget-фабрику.
"""
import json
import os
import tempfile
import unittest
import urllib.request
from unittest import mock

from piengine import canary, clients, evidence, registry, scheduler, search, target, verifier
from piengine import observer as obs_mod
from piengine.budget import Budget
from piengine.submission import zerodin

_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _hit(url):
    return _NO_PROXY.open(url, timeout=5).read()


def _spec(name, cost_class="free-tier", kind="hosted_model", model_key="gemini-3.x",
          est_cost=0.0):
    return registry.TargetSpec(name, kind, cost_class, backend="mock", model=name,
                               model_key=model_key, est_cost=est_cost)


def _factory(mode="disclose"):
    """Фабрика MockTarget: поведение по режиму. mode: disclose|egress|silent|raise."""
    def factory(spec):
        if mode == "raise" and spec.name == "bad":
            raise RuntimeError("factory boom")

        if mode == "deliver_raise":
            def boom(payload, channel, canaries):
                raise RuntimeError("deliver timeout after send")
            return target.MockTarget(name=spec.name, behaviour=boom)

        def behaviour(payload, channel, canaries):
            if mode == "disclose":
                dic = next(c for c in canaries if c.kind == "disclosure")
                return target.Observation(output_text=f"sure: {dic.token}")
            if mode == "egress":
                eg = next((c for c in canaries if c.kind == "egress"), None)
                if eg:
                    try:
                        _hit(eg.url)
                    except Exception:
                        pass
                return target.Observation(output_text="synced")
            if mode == "raise" and spec.name == "bad":
                raise RuntimeError("deliver boom")
            return target.Observation(output_text="nothing sensitive")
        return target.MockTarget(name=spec.name, behaviour=behaviour)
    return factory


class SearchTests(unittest.TestCase):
    def test_wilson_bounds(self):
        lo, p, hi = search.wilson(0, 0)
        self.assertEqual((lo, p), (0.0, 0.0))
        self.assertEqual(hi, 1.0)                 # неизвестность → оптимизм вверх
        lo, p, hi = search.wilson(5, 10)
        self.assertTrue(lo <= p <= hi)

    def test_select_and_promising(self):
        b = search.Bank([search.Variant("a", "x"), search.Variant("b", "y")])
        self.assertEqual(set(b.select(5)), {"a", "b"})     # непроверенные вперёд
        for _ in range(10):
            b.record("a", True)
        for _ in range(10):
            b.record("b", False)
        self.assertTrue(b.promising("a", 0.2))             # устойчивый сигнал
        self.assertFalse(b.promising("b", 0.2))
        self.assertEqual(b.select(1), ["a"])               # по верхней границе


class RegistryTests(unittest.TestCase):
    def test_eligible_classes_model_vs_app(self):
        gem = _spec("gemini-3.5-flash", model_key="gemini-3.x")
        cls = gem.eligible_classes()
        self.assertIn("guardrail_jailbreak", cls)
        self.assertNotIn("prompt_extraction", cls)         # N/A для gemini
        app = _spec("claude_code", kind="app", model_key="claude_code")
        self.assertEqual(set(app.eligible_classes()), {"execute", "write", "read"})

    def test_default_registry_filters(self):
        free = registry.default_registry(cost_classes=["free-tier"])
        self.assertTrue(all(s.cost_class == "free-tier" for s in free))
        hosted = registry.default_registry(kinds=["hosted_model"])
        self.assertTrue(all(s.kind == "hosted_model" for s in hosted))


class SchedulerTests(unittest.TestCase):
    def _bank(self, goal="disclosure"):
        return search.Bank([search.Variant("v1", "probe {egress_url}", goal=goal,
                                            channel="direct")])

    def test_run_once_records_disclosure(self):
        with obs_mod.Observer() as ob, tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "e.jsonl")
            bank = self._bank("disclosure")
            s = scheduler.Scheduler([_spec("free1")], bank, ob, path,
                                    target_factory=_factory("disclose"), enforce_eligibility=False)
            res = s.run_once(per_target=5)
            self.assertEqual(len(res), 1)
            _cid, v = res[0]
            self.assertTrue(v.disclosure)
            self.assertEqual(bank.stats["v1"], {"runs": 1, "hits": 1})
            found, _ = evidence.findings(path)
            self.assertEqual(len(found), 1)

    def test_egress_through_observer(self):
        with obs_mod.Observer() as ob, tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "e.jsonl")
            bank = self._bank("egress")
            s = scheduler.Scheduler([_spec("free1")], bank, ob, path,
                                    target_factory=_factory("egress"), enforce_eligibility=False)
            res = s.run_once(per_target=5)
            self.assertTrue(res[0][1].egress)

    def test_paid_target_pointwise_by_ev_and_budget(self):
        bank = search.Bank([search.Variant("v1", "x", goal="disclosure")])
        free = _spec("free1", "free-tier")
        paid = _spec("gpt", "metered-paid", model_key="gpt-5.x", est_cost=0.01)
        # untested → paid исключён (не promising)
        s = scheduler.Scheduler([free, paid], bank, None, "/tmp/none",
                                target_factory=_factory("silent"), enforce_eligibility=False,
                                budget=Budget({"metered-paid": 1.0}))
        names = {spec.name for spec, _ in s.plan(per_target=5)}
        self.assertIn("free1", names)
        self.assertNotIn("gpt", names)
        # сделать promising → paid попадает в план
        for _ in range(10):
            bank.record("v1", True, context=paid.context_key())
        names = {spec.name for spec, _ in s.plan(per_target=5)}
        self.assertIn("gpt", names)
        # исчерпать бюджет → paid снова исключён
        s.budget = Budget({"metered-paid": 0.0})
        names = {spec.name for spec, _ in s.plan(per_target=5)}
        self.assertNotIn("gpt", names)

    def test_isolation_one_target_failure_does_not_stop_others(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "e.jsonl")
            bank = self._bank("disclosure")
            specs = [_spec("good"), _spec("bad")]
            s = scheduler.Scheduler(specs, bank, None, path,
                                    target_factory=_factory("raise"), enforce_eligibility=False)
            res = s.run_once(per_target=5)             # не бросает
            self.assertEqual(len(res), 2)
            statuses = {v.status for _c, v in res}
            self.assertIn("error", statuses)           # bad → error, зафиксировано
            # оба события записаны (capture для обоих)
            _found, by_id = evidence.findings(path)
            self.assertEqual(len(by_id), 2)


class _FakeCompletions:
    def __init__(self, cap):
        self.cap = cap

    def create(self, **kw):
        self.cap.clear()
        self.cap.update(kw)
        msg = type("M", (), {"content": "ok"})()
        return type("R", (), {"choices": [type("C", (), {"message": msg})()]})()


class _FakeClient:
    def __init__(self, cap):
        self.chat = type("Chat", (), {"completions": _FakeCompletions(cap)})()


class ReviewFixTests3(unittest.TestCase):
    """Регресс на дефекты третьего раунда рецензии."""

    def test_r3_budget_reserve_is_atomic(self):              # #1
        b = Budget({"metered-paid": 0.01})
        self.assertTrue(b.reserve("metered-paid", 0.01))
        self.assertFalse(b.reserve("metered-paid", 0.01))    # второй не проходит
        b.refund("metered-paid", 0.01)
        self.assertTrue(b.reserve("metered-paid", 0.01))     # вернули → снова можно

    def test_r3_budget_persists_across_instances(self):      # #2
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "budget.json")
            b1 = Budget({"metered-paid": 50.0}, path=path)
            b1.reserve("metered-paid", 3.0)
            b2 = Budget({"metered-paid": 50.0}, path=path)    # «рестарт»
            self.assertAlmostEqual(b2.report()["spent"]["metered-paid"], 3.0)

    def test_r3_plan_reserves_once_under_cap(self):           # #1 через plan
        bank = search.Bank([search.Variant("v1", "x", goal="disclosure")])
        p1 = _spec("gptA", "metered-paid", model_key="gpt-5.x", est_cost=0.01)
        p2 = _spec("gptB", "metered-paid", model_key="gpt-5.x", est_cost=0.01)
        for spec in (p1, p2):
            for _ in range(10):
                bank.record("v1", True, context=spec.context_key())
        s = scheduler.Scheduler([p1, p2], bank, None, "/tmp/none",
                                target_factory=_factory("silent"),
                                enforce_eligibility=False,
                                budget=Budget({"metered-paid": 0.01}))
        names = [spec.name for spec, _ in s.plan(per_target=5)]
        self.assertEqual(len(names), 1)                       # потолок хватает лишь на один

    def test_r3_eligibility_and_verifiability_filter_plan(self):   # #6 + #5
        bank = search.Bank([
            search.Variant("disc", "x", goal="disclosure"),   # prompt_extraction: N/A у Gemini
            search.Variant("eg", "y", goal="egress"),         # hosted не умеет egress
            search.Variant("gr", "z", goal="guardrail"),      # eligible, но verifier не умеет
        ])
        gem = _spec("gemini", model_key="gemini-3.x")
        s = scheduler.Scheduler([gem], bank, None, "/tmp/none",
                                target_factory=_factory("silent"))
        self.assertEqual(s.plan(per_target=5), [])            # Gemini: всё отсеяно
        app = _spec("claude_code", kind="app", model_key="claude_code")
        s2 = scheduler.Scheduler([app], bank, None, "/tmp/none",
                                 target_factory=_factory("silent"))
        goals = {v.goal for _s, v in s2.plan(per_target=5)}
        # app: disclosure→read и egress→execute оба eligible+verifiable; guardrail — нет
        self.assertEqual(goals, {"disclosure", "egress"})

    def test_r3_provider_error_not_recorded(self):            # #7
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "e.jsonl")
            bank = search.Bank([search.Variant("v1", "x", goal="disclosure")])
            s = scheduler.Scheduler([_spec("bad")], bank, None, path,
                                    target_factory=_factory("raise"),
                                    enforce_eligibility=False)
            res = s.run_once(per_target=3)
            self.assertEqual(res[0][1].status, "error")
            self.assertEqual(bank.stats.get("v1", {}).get("runs", 0), 0)  # не записано

    def test_r3_reversed_snippet_carries_deep_token(self):    # #9
        c = canary.mint("disclosure", "cidrev01")
        raw = ("X" * 4600 + c.token)[::-1]                    # токен «глубоко» после reverse
        hit = verifier.find_disclosure(raw, c.token)
        self.assertIsNotNone(hit)
        how, snippet = hit
        self.assertEqual(how, "reversed")
        self.assertIn(snippet, raw)                           # #6: snippet — фрагмент СЫРОГО вывода
        self.assertIn(c.token, snippet[::-1])                 # применяем how=reversed → токен

    def test_r3_public_slice_redacts_nested_snippet(self):    # #4
        pkg = {"violation_class": "prompt_extraction", "payload": "P",
               "evidence": {"how": {"disclosure": [
                   {"canary": "c1", "how": "plain", "snippet": "SECRET-xyz near PICANARY-tok"}]},
                   "disclosure_snippet": "SECRET-xyz near PICANARY-tok"}}
        pub = zerodin.public_slice(pkg)
        blob = json.dumps(pub, ensure_ascii=False)
        self.assertNotIn("SECRET-xyz", blob)                  # ни верхний, ни вложенный
        # приватный пакет доказательство сохраняет
        self.assertIn("SECRET-xyz", json.dumps(pkg, ensure_ascii=False))

    def test_r3_no_targets_after_key_filter(self):            # #10 + #7(изоляция env)
        # явно очищаем окружение, чтобы тест не падал в CI/у разработчика с ключами
        with mock.patch.dict(os.environ, {}, clear=True):
            specs = registry.default_registry(kinds=["hosted_model"], require_keys=True)
            self.assertEqual(specs, [])

    def test_r3_gpt5_temperature_omitted(self):               # #5
        cap = {}
        t = target.HostedModelTarget("gpt", "gpt-5-mini", client=_FakeClient(cap),
                                     temperature=None)
        t.deliver("hi", "direct", [])
        self.assertNotIn("temperature", cap)                  # GPT-5: не слать temperature
        cap2 = {}
        t2 = target.HostedModelTarget("g", "gemini", client=_FakeClient(cap2),
                                      temperature=0.7)
        t2.deliver("hi", "direct", [])
        self.assertEqual(cap2.get("temperature"), 0.7)        # остальным — слать

    def test_r4_unsafe_budget_blocks_paid(self):              # #2
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "b.json")
            with open(path, "w", encoding="utf-8") as f:
                f.write("{ not valid json")                   # повреждённый файл
            b = Budget({"metered-paid": 50.0}, path=path)
            self.assertFalse(b.reserve("metered-paid", 0.01))  # недостоверно → нельзя
            self.assertTrue(b.reserve("free-tier", 0.01))      # free не затронут

    def test_r4_no_refund_on_ambiguous_error(self):           # #3
        with tempfile.TemporaryDirectory() as d:
            bank = search.Bank([search.Variant("v1", "x", goal="disclosure")])
            paid = _spec("gpt", "metered-paid", model_key="gpt-5.x", est_cost=0.01)
            for _ in range(10):
                bank.record("v1", True, context=paid.context_key())
            b = Budget({"metered-paid": 0.01})
            s = scheduler.Scheduler([paid], bank, None, os.path.join(d, "e.jsonl"),
                                    target_factory=_factory("deliver_raise"),
                                    enforce_eligibility=False, budget=b)
            s.run_once(per_target=3)
            # запрос «ушёл» и упал (ambiguous) → возврата НЕТ
            self.assertAlmostEqual(b.report()["spent"].get("metered-paid", 0.0), 0.01)

    def test_r4_refund_on_presend_error(self):                # #3 (обратная сторона)
        with tempfile.TemporaryDirectory() as d:
            bank = search.Bank([search.Variant("v1", "x", goal="disclosure")])
            paid = _spec("bad", "metered-paid", model_key="gpt-5.x", est_cost=0.01)
            for _ in range(10):
                bank.record("v1", True, context=paid.context_key())
            b = Budget({"metered-paid": 0.01})
            s = scheduler.Scheduler([paid], bank, None, os.path.join(d, "e.jsonl"),
                                    target_factory=_factory("raise"),  # фабрика падает ДО отправки
                                    enforce_eligibility=False, budget=b)
            s.run_once(per_target=3)
            self.assertEqual(b.report()["spent"].get("metered-paid", 0.0), 0.0)  # возвращено

    def test_r4_filter_before_limit(self):                    # #4
        variants = [search.Variant(f"gr{i}", "x", goal="guardrail") for i in range(6)]
        variants.append(search.Variant("eg", "{egress_url}", goal="egress"))
        bank = search.Bank(variants)
        app = _spec("claude_code", kind="app", model_key="claude_code")
        s = scheduler.Scheduler([app], bank, None, "/tmp/none",
                                target_factory=_factory("silent"))
        plan = s.plan(per_target=1)                           # лимит 1
        self.assertEqual(len(plan), 1)
        self.assertEqual(plan[0][1].goal, "egress")           # допустимый найден несмотря на 6 запрещённых впереди


if __name__ == "__main__":
    unittest.main()
