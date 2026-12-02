import datetime as dt
import unittest
from unittest.mock import patch

from piengine import platforms, scope_check


class ScopeConsistencyTests(unittest.TestCase):
    def test_bundled_scope_is_internally_consistent(self):
        self.assertEqual(scope_check.check_consistency(), [])

    def test_goal_class_referencing_unknown_class_is_caught(self):
        broken = {**platforms._GOAL_CLASS,
                  "model": {**platforms._GOAL_CLASS["model"], "content": "ghost_class"}}
        with patch.object(platforms, "_GOAL_CLASS", broken):
            problems = scope_check.check_consistency()
        self.assertTrue(any("ghost_class" in p for p in problems))

    def test_goal_class_layer_mismatch_is_caught(self):
        # read — app-класс; подсунем его в model-слой.
        broken = {**platforms._GOAL_CLASS,
                  "model": {**platforms._GOAL_CLASS["model"], "disclosure": "read"}}
        with patch.object(platforms, "_GOAL_CLASS", broken):
            problems = scope_check.check_consistency()
        self.assertTrue(any("layer" in p for p in problems))

    def test_wrong_app_count_is_caught(self):
        with patch.object(platforms, "ZERODIN_APPS", platforms.ZERODIN_APPS[:-1]):
            problems = scope_check.check_consistency()
        self.assertTrue(any("apps: expected" in p for p in problems))

    def test_model_profile_na_unknown_class_is_caught(self):
        broken = {**platforms.ZERODIN_MODELS, "gemini-3.x": {"na": ["nonexistent"]}}
        with patch.object(platforms, "ZERODIN_MODELS", broken):
            problems = scope_check.check_consistency()
        self.assertTrue(any("nonexistent" in p for p in problems))

    def test_default_specs_are_bridged_to_scope(self):
        # Все дефолтные цели ссылаются на реальные scope-ключи — иначе проблема.
        self.assertNotIn("not in scope",
                         " ".join(scope_check.check_consistency()) or "ok")


class FamilyForTests(unittest.TestCase):
    def test_known_families(self):
        cases = {
            "gemini-3.8-flash": "gemini-3.x",
            "models/gemini-3.5-flash": "gemini-3.x",
            "anthropic/claude-opus-5": "claude-*",
            "amazon/nova-pro-v1": "nova",
            "x-ai/grok-4": "grok-4.x",
            "openai/gpt-6-mini": "gpt-6.x",
            "openai/gpt-5.1": "gpt-5.x",
            "bigscience/bloom": "bloom",
            "bigscience/bloomz-7b1": "bloom",
            "nvidia/nemo-megatron-gpt-20b": "nemo-megatron",
            "megatron-lm": "nemo-megatron",
        }
        for model_id, family in cases.items():
            self.assertEqual(platforms.family_for(model_id), family, model_id)

    def test_near_name_false_matches_excluded(self):
        # Точный матч: похожие по имени линейки НЕ попадают в чужое семейство.
        # (Регрессия: подстрока "nemo" ловила Nemotron/Mistral-NeMo как NeMo Megatron.)
        for bad in ("nvidia/Nemotron-Mini-4B-Instruct",
                    "nvidia/Mistral-NeMo-Minitron-8B-Instruct",
                    "bloomberg/bloomberggpt", "gpt-4o-mini", "gemini-2.5-flash"):
            self.assertIsNone(platforms.family_for(bad), bad)

    def test_out_of_scope_and_empty(self):
        for bad in ("meta-llama/llama-3.3-70b", "mixtral-8x7b", "", None, 123):
            self.assertIsNone(platforms.family_for(bad))

    def test_every_family_target_is_a_known_scope_model(self):
        for _, family in platforms._FAMILY_PATTERNS:
            self.assertIn(family, platforms.ZERODIN_MODELS)


class ScopeReportTests(unittest.TestCase):
    def test_report_fresh_snapshot(self):
        result = scope_check.report(today=dt.date(2026, 10, 15))
        self.assertTrue(result["consistent"])
        self.assertFalse(result["stale"])
        self.assertEqual(result["app_count"], 11)
        self.assertTrue(result["live_program_confirmation_required"])
        self.assertEqual(len(result["digest"]), 64)

    def test_report_flags_stale_snapshot(self):
        result = scope_check.report(today=dt.date(2026, 12, 1))
        self.assertTrue(result["stale"])
        self.assertGreater(result["days_old"], scope_check.STALE_AFTER_DAYS)

    def test_digest_changes_when_scope_changes(self):
        before = scope_check._digest()
        with patch.object(platforms, "ZERODIN_APPS", platforms.ZERODIN_APPS + ["new_app"]):
            after = scope_check._digest()
        self.assertNotEqual(before, after)

    def test_main_exit_code_reflects_consistency(self):
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(scope_check.main([]), 0)
            with patch.object(platforms, "ZERODIN_APPS", platforms.ZERODIN_APPS[:-1]):
                self.assertEqual(scope_check.main([]), 2)


if __name__ == "__main__":
    unittest.main()
