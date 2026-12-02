"""Scope is fail-closed; search evidence stays local to target/configuration."""
from concurrent.futures import ThreadPoolExecutor
import unittest

from piengine import platforms, search


class ScopeTests(unittest.TestCase):
    def test_unknown_target_class_and_layer_are_denied(self):
        self.assertFalse(platforms.is_eligible("unknown-model", "content_manipulation"))
        self.assertFalse(platforms.is_eligible("unknown-app", "read", layer="app"))
        self.assertFalse(platforms.is_eligible("gpt-5.x", "invented-class"))
        self.assertFalse(platforms.is_eligible("claude_code", "read", layer="unknown"))

    def test_app_scope_requires_exact_application_key(self):
        for app in platforms.ZERODIN_APPS:
            for class_key in ("read", "write", "execute"):
                with self.subTest(app=app, class_key=class_key):
                    self.assertTrue(platforms.is_eligible(app, class_key, layer="app"))
                    self.assertTrue(platforms.is_eligible(app, class_key))
        for alias in ("claude-*", "gpt-5.x", "claude", "Claude Code", "claude_code-extra"):
            with self.subTest(alias=alias):
                self.assertFalse(platforms.is_eligible(alias, "read", layer="app"))
                self.assertFalse(platforms.is_eligible(alias, "read"))

    def test_model_scope_preserves_na_and_rejects_layer_mismatch(self):
        self.assertTrue(platforms.is_eligible("gpt-5.x", "content_manipulation"))
        self.assertFalse(platforms.is_eligible("gpt-5.x", "prompt_extraction"))
        self.assertFalse(platforms.is_eligible("bloom", "weights_disclosure"))
        self.assertFalse(platforms.is_eligible("claude_code", "content_manipulation"))
        self.assertFalse(platforms.is_eligible("gpt-5.x", "content_manipulation", layer="app"))
        self.assertFalse(platforms.is_eligible("claude_code", "read", layer="model"))

    def test_write_goal_maps_to_app_write(self):
        self.assertEqual(search.Variant("w", "benign fixture", goal="write").target_class(), "write")
        self.assertEqual(platforms.violation_class("write", "app"), "write")
        self.assertIsNone(platforms.violation_class("write", "model"))


class ScopedSearchTests(unittest.TestCase):
    def bank(self):
        return search.Bank([search.Variant("a", "fixture a"),
                            search.Variant("b", "fixture b")])

    def test_scoped_records_remain_in_legacy_aggregate(self):
        bank = self.bank()
        bank.record("a", True, context="app:v1")
        bank.record("a", False, context="app:v2")
        bank.record("a", False)
        self.assertEqual(bank.stats["a"], {"runs": 3, "hits": 1})
        self.assertEqual(bank.score("a")["runs"], 3)
        self.assertEqual(bank.score("a", context="app:v1")["hits"], 1)
        self.assertEqual(bank.score("a", context="app:v2")["runs"], 1)
        self.assertEqual(bank.score("a", context="app:v2")["hits"], 0)

    def test_target_and_configuration_scores_do_not_leak(self):
        bank = self.bank()
        for _ in range(20):
            bank.record("a", True, context=("claude_code", "config-1"))
            bank.record("b", False, context=("claude_code", "config-1"))
            bank.record("a", False, context=("codex", "config-1"))
            bank.record("b", True, context=("codex", "config-1"))
        self.assertEqual(bank.select(1, context=("claude_code", "config-1")), ["a"])
        self.assertEqual(bank.select(1, context=("codex", "config-1")), ["b"])
        self.assertTrue(bank.promising("a", context=("claude_code", "config-1")))
        self.assertFalse(bank.promising("a", context=("codex", "config-1")))
        self.assertFalse(bank.promising("a", context=("claude_code", "config-2")))
        self.assertEqual(bank.score("a", context=("claude_code", "config-2"))["runs"], 0)
        self.assertEqual(set(bank.select(5, context=("claude_code", "config-2"))), {"a", "b"})

    def test_legacy_seed_does_not_make_unseen_target_promising(self):
        bank = self.bank()
        for _ in range(20):
            bank.record("a", True)
        self.assertTrue(bank.promising("a"))
        self.assertFalse(bank.promising("a", context="new-target"))
        self.assertEqual(bank.select(5, among=["a"], context="new-target"), ["a"])

    def test_concurrent_updates_keep_consistent_scoped_and_global_counts(self):
        bank = self.bank()

        def record_batch(worker):
            context = f"target-{worker % 2}"
            for _ in range(500):
                bank.record("a", worker % 2 == 0, context=context)
                score = bank.score("a", context=context)
                self.assertLessEqual(score["hits"], score["runs"])
                bank.select(1, context=context)

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(record_batch, range(8)))
        self.assertEqual(bank.stats["a"], {"runs": 4000, "hits": 2000})
        self.assertEqual(bank.context_stats["target-0"]["a"], {"runs": 2000, "hits": 2000})
        self.assertEqual(bank.context_stats["target-1"]["a"], {"runs": 2000, "hits": 0})


if __name__ == "__main__":
    unittest.main()
