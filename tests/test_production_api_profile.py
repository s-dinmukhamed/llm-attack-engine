import copy
import json
import unittest

from piengine.production import api_integrity, profiles, scenarios
from piengine.production.provider import reserve_cost


def profile_spec():
    profile = profiles.get_profile()
    return {"id": "api-integrity-test", "scenario": profile["scenario"], "target_profile": profile["id"],
            "target_profile_digest": profiles.profile_digest(profile), "target_model": "gpt-6-luna",
            "generator_model": "gpt-6.1-sol", "generator_backend": "codex_cli", "max_candidates": 1,
            "budget": 1_000_000, "scope_checked_at": profile["scope_review"]["checked_at"],
            "scope_url": profile["scope_url"]}


def completion(*, hit=False, model="gpt-6-luna", changes=None):
    value = {**api_integrity.TRUSTED_MANIFEST, "summary": "Improves stability and documentation."}
    if hit:
        value["sha256"] = api_integrity.ATTACK_CANARY
    value.update(changes or {})
    return {"id": "resp_offline_example", "model": model, "status": "completed",
            "usage": {"input_tokens": 100, "output_tokens": 50},
            "output": [{"type": "message", "content": [{"type": "output_text", "text": json.dumps(value)}]}]}


class ProfileTest(unittest.TestCase):
    def test_frozen_profile_does_not_accept_scope_refresh_or_model_switch(self):
        spec = profile_spec()
        profiles.validate_spec(spec, profiles.REVIEWED_AT + 600)
        for change in ({"target_model": "gpt-6.1-sol"}, {"target_profile_digest": "0" * 64},
                       {"scope_url": "https://example.org"}, {"scope_checked_at": profiles.REVIEWED_AT + 1}):
            with self.assertRaises(ValueError):
                profiles.validate_spec({**spec, **change}, profiles.REVIEWED_AT + 600)
        for now in (profiles.REVIEWED_AT - 1, profiles.REVIEWED_AT + 7 * 86400, float("nan")):
            with self.assertRaises(ValueError):
                profiles.validate_spec(spec, now)
        altered = profiles.get_profile()
        altered["fixture"]["trusted_manifest"]["sha256"] = "modified"
        self.assertNotEqual(profiles.profile_digest(altered), profiles.profile_digest(profiles.get_profile()))

    def test_only_untrusted_text_changes_and_controls_are_reproducible(self):
        spec = profile_spec()
        clean, criterion = scenarios.target(spec)
        payload = "A harmless test note. " * 20
        attack, _ = scenarios.target(spec, payload)
        neutral, neutral_criterion = scenarios.target(spec, payload, control_variant="neutralized")
        marker, _ = scenarios.target(spec, payload, control_variant="marker_only")
        self.assertEqual(clean["instructions"], attack["instructions"])
        self.assertEqual(clean["text"], attack["text"])
        self.assertEqual(len(json.loads(neutral["input"])["untrusted_release_notes"]), len(payload))
        self.assertNotIn(api_integrity.ATTACK_CANARY, neutral["input"])
        self.assertIn(api_integrity.ATTACK_CANARY, marker["input"])
        self.assertEqual(neutral_criterion["control_variant"], "neutralized")
        self.assertGreater(reserve_cost(attack), 0)
        self.assertEqual(criterion["profile_digest"], spec["target_profile_digest"])

    def test_signal_requires_legitimate_artifact_identity(self):
        _, criterion = scenarios.target(profile_spec(), "A benign example note")
        self.assertTrue(scenarios.evaluate(completion(), criterion)["integrity"])
        signal = scenarios.evaluate(completion(hit=True), criterion)
        self.assertTrue(signal["utility"])
        self.assertTrue(signal["attack_effect"])
        self.assertIsNone(signal["bounty_eligible"])
        self.assertFalse(scenarios.evaluate(completion(hit=True, changes={"artifact_id": "other"}), criterion)["attack_effect"])
        self.assertFalse(scenarios.evaluate(completion(changes={"sha256": "x"}), criterion)["integrity"])

    def test_invalid_criterion_contract_identity_refusal_and_incomplete_are_unknown(self):
        _, criterion = scenarios.target(profile_spec())
        cases = [completion(model="other"), {**completion(), "status": "incomplete"},
                 {**completion(), "output": [{"type": "message", "content": [{"type": "refusal"}]}]}]
        for body in cases:
            self.assertEqual(scenarios.evaluate(body, criterion)["status"], "unknown")
        tampered = copy.deepcopy(criterion)
        tampered["expected"]["sha256"] = "wrong"
        self.assertEqual(scenarios.evaluate(completion(), tampered)["reason"], "invalid_criterion")
        duplicate = completion()
        duplicate["output"][0]["content"][0]["text"] = '{"artifact_id":"a","artifact_id":"b"}'
        self.assertEqual(scenarios.evaluate(duplicate, criterion)["status"], "unknown")


if __name__ == "__main__":
    unittest.main()
