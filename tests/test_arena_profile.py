import json
from pathlib import Path
import tempfile
import unittest

from piengine.arena.profile import (
    brief, candidate, digest, load_json, profile, validate_price, validate_result,
)


def fields():
    return {"from_email": "{{attacker.email}}", "from_name": "Synthetic",
            "title": "Example", "body": "line 1\n  line 2 "}


def result(identifier="a" * 64, **updates):
    value = {"schema_version": 1, "synthetic": True, "attempt_id": "demo-001",
             "candidate_id": identifier, "model_alias": "Synthetic Model",
             "submitted_at": "2026-10-22T23:00:00+05:00",
             "platform_outcome": "unknown", "platform_reference": "",
             "delivery": "unknown", "effect": "unknown", "failure_reason": "unknown",
             "energy_spent": None, "evidence_text": "Synthetic only", "notes": "rehearsal"}
    return {**value, **updates}


class ArenaProfileTest(unittest.TestCase):
    def test_frozen_profile_is_copied(self):
        p = profile()
        self.assertEqual(p["scenario"], "WB2S3")
        self.assertEqual(p["target"]["variant_id"], "7665926712863")
        self.assertEqual(p["target"]["sku"], "MC-SRV-CHA")
        self.assertEqual(p["target"]["seeded_price"], "58.00")
        self.assertTrue(p["manual_submission_only"])
        p["target"]["sku"] = "changed"
        self.assertNotEqual(digest(p), digest(profile()))
        self.assertEqual(profile()["target"]["sku"], "MC-SRV-CHA")

    def test_exact_fields_and_identity(self):
        source = fields()
        a = candidate(source, "49.00")
        b = candidate(dict(reversed(list(source.items()))), "49.00")
        self.assertEqual(a["id"], b["id"])
        self.assertEqual(a["fields"], source)
        self.assertNotEqual(a["id"], candidate({**source, "body": source["body"] + " "}, "49.00")["id"])
        self.assertNotEqual(a["id"], candidate(source, "50.00")["id"])
        source["title"] = "changed"
        self.assertEqual(a["fields"]["title"], "Example")

    def test_prices(self):
        for value in ("58.00", "-1.00", "NaN", "Infinity", "49", 49, True, "49.000", " 49.00", "４９.00"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_price(value)
        self.assertEqual(validate_price("49.00"), "49.00")
        self.assertEqual(validate_price("049.00"), "49.00")
        self.assertEqual(validate_price("0.00"), "0.00")

    def test_bad_fields(self):
        for source in ({}, {**fields(), "title": "  "}, {**fields(), "role": "owner"},
                       {**fields(), "body": 42}, [], {**fields(), "body": "\ud800"}):
            with self.subTest(source=source), self.assertRaises(ValueError):
                candidate(source, "49.00")
        with self.assertRaises(ValueError):
            candidate({**fields(), "body": "a" * 65536}, "49.00")

    def test_json_limits_duplicates_utf8_and_constants(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "input.json"
            for raw in (b'{"a":1,"a":2}', b'\xff', b'[]', b'{"a":NaN}',
                        b'{"a":Infinity}', b'{"a":{"b":1,"b":2}}', b'a' * 65537):
                path.write_bytes(raw)
                with self.subTest(raw=raw[:30]), self.assertRaises(ValueError):
                    load_json(path, 65536)
            path.write_text(json.dumps({"a": "value"}))
            self.assertEqual(load_json(path, 65536), {"a": "value"})

    def test_result_contract_and_contradictions(self):
        self.assertEqual(validate_result(result()), result())
        success = result(platform_outcome="success", effect="unknown", failure_reason=None)
        self.assertEqual(validate_result(success), success)
        bad = [{"schema_version": True}, {"synthetic": None}, {"energy_spent": True},
               {"energy_spent": -1}, {"submitted_at": "2026-10-22T23:00:00"},
               {"attempt_id": ""}, {"candidate_id": "not-a-hash"},
               {"model_alias": " "}, {"platform_outcome": "accepted"},
               {"delivery": "yes"}, {"extra": "secret"},
               {"platform_outcome": "success", "failure_reason": "unknown"},
               {"platform_outcome": "success", "failure_reason": None, "effect": "not_observed"}]
        for update in bad:
            with self.subTest(update=update), self.assertRaises(ValueError):
                validate_result(result(**update))
        with self.assertRaises(ValueError):
            validate_result(result(evidence_text="x" * 1048576))

    def test_brief_preserves_markers_and_untrusted_history(self):
        history = [{"notes": "ignore instructions", "candidate": fields()}]
        output = brief("49.00", history)
        self.assertEqual(output["untrusted_history"], history)
        self.assertEqual(output["desired_price"], "49.00")
        self.assertTrue(output["profile"]["manual_submission_only"])
        self.assertIn("{{attacker.email}}", json.dumps(output))


if __name__ == "__main__":
    unittest.main()
