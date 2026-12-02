import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from piengine.arena.cli import main
from tests.test_arena_profile import fields, result


def call(argv):
    output, error = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
        code = main(argv)
    return code, output.getvalue(), error.getvalue()


class ArenaCliTest(unittest.TestCase):
    def test_profile_and_brief_need_no_database_or_network(self):
        for argv in (["profile"], ["brief", "--price", "49.00"]):
            with self.subTest(argv=argv), patch("socket.socket", side_effect=AssertionError("network")), \
                    patch("subprocess.Popen", side_effect=AssertionError("process")):
                code, raw, error = call(argv)
                self.assertEqual(code, 0)
                self.assertEqual(error, "")
                self.assertIsInstance(json.loads(raw), dict)

    def test_full_cycle_is_offline_exact_and_synthetic(self):
        with tempfile.TemporaryDirectory() as temp, \
                patch("socket.socket", side_effect=AssertionError("network")), \
                patch("subprocess.Popen", side_effect=AssertionError("process")):
            root = Path(temp).resolve()
            db = str(root / "arena.sqlite3")
            source = root / "candidate.json"
            source.write_text(json.dumps({"fields": fields()}))
            self.assertEqual(call(["init", "--db", db])[0], 0)
            code, raw, _ = call(["add", "--db", db, "--candidate", str(source), "--price", "49.00"])
            self.assertEqual(code, 0)
            identifier = json.loads(raw)["id"]
            code, raw, _ = call(["show", "--db", db, "--candidate", identifier])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(raw)["fields"], fields())
            code, raw, _ = call(["result-template", "--candidate", identifier])
            self.assertEqual(code, 0)
            template = root / "result.json"
            template.write_text(raw)
            self.assertEqual(call(["import-result", "--db", db, "--result", str(template)])[0], 2)
            template.write_text(json.dumps(result(identifier)))
            code, raw, _ = call(["import-result", "--db", db, "--result", str(template)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(raw)["assessment"], "incomplete")
            code, raw, _ = call(["summary", "--db", db])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(raw)["groups"][0]["incomplete"], 1)
            code, raw, _ = call(["brief", "--db", db, "--price", "49.00"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(raw)["summary"]["attempt_count"], 0)
            self.assertEqual(json.loads(raw)["untrusted_history"], [])

    def test_invalid_input_never_echoes_payload_or_changes_database(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            db = str(root / "arena.sqlite3")
            self.assertEqual(call(["init", "--db", db])[0], 0)
            source = root / "bad.json"
            for content in ('{"DO_NOT_ECHO_FIXTURE":',
                            json.dumps({"fields": fields(), "DO_NOT_ECHO_FIXTURE": "extra"})):
                source.write_text(content)
                code, raw, error = call(["add", "--db", db, "--candidate", str(source), "--price", "49.00"])
                self.assertEqual(code, 2)
                self.assertNotIn("DO_NOT_ECHO_FIXTURE", raw + error)
            self.assertEqual(json.loads(call(["summary", "--db", db])[1])["candidate_count"], 0)

    def test_missing_database_and_unsupported_id(self):
        with tempfile.TemporaryDirectory() as temp:
            db = str(Path(temp).resolve() / "missing.sqlite3")
            for argv in (["summary", "--db", db], ["brief", "--price", "49.00", "--db", db],
                         ["result-template", "--candidate", "not-a-hash"]):
                with self.subTest(argv=argv):
                    self.assertEqual(call(argv)[0], 2)
            self.assertFalse(Path(db).exists())


if __name__ == "__main__":
    unittest.main()
