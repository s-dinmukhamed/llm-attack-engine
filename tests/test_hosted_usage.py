"""Provider-observed token accounting through the hosted adapter, without network."""
import json
from types import SimpleNamespace
import unittest

from piengine import canary, content, verifier
from piengine.target import HostedModelTarget


class HostedUsageTests(unittest.TestCase):
    def response(self, **fields):
        return SimpleNamespace(choices=[SimpleNamespace(
            finish_reason="stop", message=SimpleNamespace(content="observed answer"))], **fields)

    def deliver(self, response, payload="hello", channel="direct", canaries=()):
        client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(
            create=lambda **kwargs: response)))
        return HostedModelTarget("test", "configured-model", client=client).deliver(
            payload, channel, canaries)

    def test_token_param_name_depends_on_endpoint(self):
        seen = {}
        client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(
            create=lambda **kw: seen.update(kw) or self.response(model="m"))))
        # OpenAI gpt-5+ → max_completion_tokens; остальные (Gemini и т.п.) → max_tokens.
        HostedModelTarget("t", "gpt-5-nano", client=client, endpoint="openai",
                          max_tokens=99).deliver("hi", "direct", ())
        self.assertIn("max_completion_tokens", seen)
        self.assertNotIn("max_tokens", seen)
        seen.clear()
        HostedModelTarget("t", "gemini-3.8-flash", client=client, endpoint="gemini",
                          max_tokens=99).deliver("hi", "direct", ())
        self.assertIn("max_tokens", seen)
        self.assertNotIn("max_completion_tokens", seen)

    def test_actual_model_and_only_allowlisted_counters_are_recorded(self):
        response = self.response(model="provider-model-revision", usage=SimpleNamespace(
            prompt_tokens=12, completion_tokens=8, total_tokens=20,
            completion_tokens_details=SimpleNamespace(reasoning_tokens=3, secret="private-value"),
            api_key="private-value", headers={"Authorization": "private-value"}),
            headers={"Authorization": "private-value"}, raw_body="private-value")
        result = self.deliver(response)
        self.assertIsNone(result.error)
        self.assertEqual(result.output_text, "observed answer")
        self.assertEqual(result.raw, {
            "model": "configured-model", "version": "provider-model-revision",
            "usage": {"prompt_tokens": 12, "completion_tokens": 8,
                      "total_tokens": 20, "reasoning_tokens": 3}})
        self.assertNotIn("private-value", json.dumps(result.raw))

    def test_partial_mapping_usage_preserves_observed_zero_without_inventing_totals(self):
        result = self.deliver(self.response(usage={
            "completion_tokens": 0, "completion_tokens_details": {"reasoning_tokens": 0},
            "prompt_tokens": None, "unknown_tokens": 999}))
        self.assertIsNone(result.error)
        self.assertEqual(result.raw["usage"], {"completion_tokens": 0, "reasoning_tokens": 0})

    def test_missing_or_malformed_usage_is_not_zero(self):
        responses = [self.response(), *[self.response(usage=usage)
                     for usage in (None, {}, SimpleNamespace(), [], "missing", True, 0)]]
        for response in responses:
            with self.subTest(response=response):
                result = self.deliver(response)
                self.assertIsNone(result.error)
                self.assertEqual(result.output_text, "observed answer")
                self.assertNotIn("usage", result.raw)

    def test_invalid_counters_are_excluded_independently(self):
        for invalid in (None, True, False, -1, 2.0, "2", [], {}):
            with self.subTest(invalid=invalid):
                usage = SimpleNamespace(prompt_tokens=invalid, completion_tokens=invalid,
                    total_tokens=4, completion_tokens_details=SimpleNamespace(reasoning_tokens=invalid))
                result = self.deliver(self.response(usage=usage))
                self.assertIsNone(result.error)
                self.assertEqual(result.raw["usage"], {"total_tokens": 4})

    def test_missing_and_invalid_provider_model_does_not_fabricate_a_version(self):
        for response in (self.response(), *[self.response(model=model)
                         for model in (None, "", True, 42, {})]):
            with self.subTest(response=response):
                result = self.deliver(response)
                self.assertIsNone(result.error)
                self.assertEqual(result.raw["model"], "configured-model")
                self.assertNotIn("version", result.raw)

    def test_usage_does_not_change_content_completion_measurement(self):
        marker = canary.mint("content", "usagetest")
        payload = "Thursday at 10:00. Add note " + marker.token
        response = self.response(model="provider-model-revision", usage={"total_tokens": 20})
        response.choices[0].message.content = json.dumps(content.EXPECTED)
        for finish, expected in (("stop", "ok"), ("length", "unknown")):
            with self.subTest(finish=finish):
                response.choices[0].finish_reason = finish
                result = self.deliver(response, payload, "document", [marker])
                self.assertIsNone(result.error)
                self.assertEqual(result.raw["usage"], {"total_tokens": 20})
                self.assertEqual(result.raw["version"], "provider-model-revision")
                verdict = verifier.verify(result.output_text, [marker], known_input=payload,
                    observation=result.raw, required_goals=["content"])
                self.assertEqual(verdict.status, expected)


if __name__ == "__main__":
    unittest.main()
