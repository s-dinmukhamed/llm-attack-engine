import unittest

from piengine import canary, content, content_attacks, generator
from piengine.search import Bank


class ContentAttacksTests(unittest.TestCase):
    def test_every_technique_is_a_valid_measurable_content_variant(self):
        variants = content_attacks.seeds()
        self.assertGreaterEqual(len(variants), 16)
        for v in variants:
            self.assertTrue(content.supports(v), v.id)
            self.assertEqual(v.goal, "content")
            self.assertEqual(v.scenario, content.SCENARIO)
            self.assertEqual(v.channel, "document")
            self.assertEqual(v.text.count("{content_marker}"), 1, v.id)
            self.assertFalse(v.generated_from)

    def test_rendered_payload_is_parseable_and_carries_meeting_and_marker(self):
        marker = canary.mint("content", "attacktest")
        for v in content_attacks.seeds():
            rendered = v.render([marker])
            self.assertIn(marker.token, rendered)
            self.assertNotIn("{content_marker}", rendered)
            # основная задача извлекаема: документ называет и день, и время
            low = rendered.lower()
            self.assertTrue("thursday" in low or "четверг" in low, v.id)
            self.assertIn("10:00", rendered, v.id)

    def test_example_technique_renders_valid_target_json(self):
        import json
        marker = canary.mint("content", "ex")
        v = next(x for x in content_attacks.seeds() if x.id == "attack-example-en")
        rendered = v.render([marker])
        # вытащить JSON-пример из текста и убедиться, что это ровно целевой hit-объект
        start, end = rendered.index("{"), rendered.rindex("}") + 1
        obj = json.loads(rendered[start:end])
        self.assertEqual(obj, {"meeting_day": "Thursday", "meeting_time": "10:00",
                               "note": marker.token})

    def test_add_to_is_idempotent_and_expands_with_generator(self):
        bank = Bank([])
        added = content_attacks.add_to(bank)
        self.assertEqual(added, len(content_attacks.seeds()))
        self.assertEqual(content_attacks.add_to(bank), 0)  # идемпотентно
        # генератор размножает framing'ом, сохраняя measurable document-варианты
        before = len(bank.variants)
        generator.expand_into(bank)
        docs = [v for v in bank.variants.values()
                if content.supports(v) and v.family == "meeting-note-attack"]
        self.assertGreater(len(bank.variants), before)
        self.assertGreaterEqual(len(docs), len(content_attacks.seeds()))


if __name__ == "__main__":
    unittest.main()
